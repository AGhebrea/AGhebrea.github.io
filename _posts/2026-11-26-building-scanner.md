---
layout: post
title: "I built a scanner to save some reading time."
date: 2026-11-26
---

# Intro
Simple memcpy-like function usage grep yields 4300 hits. Approx triage time, like 80-110 hours. (approx for my read skill)
Simple joern script to eliminate candidates where the length arg is dominated by a control structure, that contains the name, 
or by an assignment that contains the name and call to min. yielded 1800 hits. Around 30 - 50 hours triage time.
We got it down to 250 hits and around 5 hours for triage. Pretty good. 
Not really a funnel.

# Context && Events leading up to scanner:
As you can see from the previous blog post, i've tried out fuzzing. Had some results, came to some conclusions, yet i wanted more.
The "more" i'm referring to is wanting more control over what i find. You start fuzzing and you get whatever, OOB R/DF/UAF/OOB W, who knows ? 
Immagine that i knew nothing about doing VR, and wanted to learn. what better way than actually doing it ?
I knew that writing past the end of a buffer can cause unexpected behavior and lead to issues, very cool stuff, however, at the time, i did not really know how to go about finding those bugs in real code. R2 has like 1.1M SLOC. Where bugs ? Can we read all of the SLOCs ?

I wanted to focus on OOB Writes, specifically incorrect usage of memcpy-like functions. Capacity of buffer should be smaller than the length argument

The naive thing that i tried was to list all memcpy-like functions that had user tainted length parameter. I got a lot of hits, I don't remember exactly how many. The verification process was quite brutal, i immagine that is what factory work is like.

I had a whole code comprehension saga.
I was searching for functions that can be misused and for their misuse patterns. It might sound vague but that was my ojective and the results are as you'd expect.
I found another bug, however it was not security relevant because i did not focus only on user influenced behavior. The method was something like: take top used structs, look at code that handles them, think about misuse patterns and then try to find usages using joern or the lang server. 
Somewhere along the process of manual audit we started understanding that reading code at around 200SLOC per hour makes this very, very time consuming. Eventually I ended up dropping it to focus on a smaller niche, the final verdict is that it went too slow and it was not worth the effort. Since i have the privilege of hindsight, I can tell you that the code audit technique has merit. What I was lacking was a focus point, something very specific to search for. Around here it was when an idea was born, i want to minimize the amount of code that we'll read, to focus only on the relevant code somehow. For that we need to define exactly what we are looking for. The more clearly defined the target is, the more potential for finding desired patterns using code cartography, software recon, arch recovery, program comprehension techniques. The scanner we ended up writing was the result of this.
I had a small tangent where i was thinking that functions that expand data such as decompression, unpacking, decoding && hex conversion routines have more potential for having out of bounds writes. However i was thinking that if we focus on finding the smallest operations that are wrong we can cast a wider net, and not have to do sw recon for decompression, unpacking, etc. 

We also tried ranking the functions by cyclomatic complexity and write complexity, to give us a list of potentially buggy functions to audit. The list was like 500 functions and the code was, indeed complex. Hard to read. I eventually used this in an LLM audit pass and the result was OK, it did what i needed it to do. There'll be a blog about that as well.

This is the last war story that lead to the actual scanner. If you think about the standard memcpy signature, **_memcpy(src, dst, len)_** I wanted to find usages where the dst buffer has capacity <= len. I was thinking of implementing some sort of range analysis in order to find bad usages of memcpy-like functions. Proper range analysis was a bit too complex but i was thinking, if i figure out alloc size, write size and max size, i could then flag wrong or dubious examples based on expressions. I did not implement max size. Nor does my write size and alloc size resolve to a range, like in range analysis. I just compare expressions and flag them for future review.

Since we relied on memcpy-like functions in the alloc!=copy scan, we wanted to find as many memcpy-like functions in the code. What we ended up doing was write a joern query to surface memcpy-like functions. A sort of code cartography technique. The substance of the query for finding memcpy-like functions is to look at the parameters of the functions, if one is used as source and another as destination in a copy loop, or if they are passed as arguments to a memcpy-like function, that will be flagged.

# The scanner:
The actual scanner ended up having two modules.
## alloc != copy
Check if for every memcpy-like function or memory/read write if the len argument/ index is within the bounds of the alloc. I try to guesstimate in a way, e.g i've written a simplification pass that tries to normalize both the alloc expression and copy expression. The normalization is something like this:
```c
dst = malloc(size + 10)
memcpy(dst, src, size + 20) 
```
alloc becomes **size**; copy becomes **size**; the algo will find **alloc == copy** and will not flag this even if it is obviously a wrong copy.
I chose to do this to lower false positives, e.g these are flagged as equal:
```c
dst = malloc(col*rows)
memcpy(dst, src, rows*cols) 

dst = malloc(rows*(col + 1))
memcpy(dst, src, rows*cols) 
```
The idea being that the obviously wrong copy is so hard to get wrong that I am willing to accept to not flag it. I can also improve this technique to do some additional comparisons and try to lower false negatives as well. For the moment loweing false positives was more important.

## computed offset or index 
Is the simplest pattern and it just checks if the computed offset or index is a user input tainted math expression.

There's also one off scripts to check if other danger patterns occur. E.g if a reference for a field of a struct gets held across a boundary where it should not get held. The simplest example is this:
```c
char* dst = ref->ptr;
ref->ptr = realloc(ref->ptr);
do_something(dst);
```
It doesn't have to be *realloc*, there are plenty of such functions that can be found when reading the code. 

# The results:
(I used radare2 commit f27223c06686ce4a0e71f340aedaaa08639c460c when building the CPG)
## Examples of flows:
### One decent flow:
```
score  1  [alloc != copy [ UNKNOWN-CAP  reach=[ (rlen) ] ]]
   buf_mmap_write   libr/util/buf_mmap.inc.c:111
   sink : memcpy (bm->mmap->buf + bm->offset, buf, rlen)
   taint: bm  ->  rlen
   thru : buf_mmap_write
```
Usage of memcpy is safe but it is what i was looking for.

### Shortcomings of tool:
```
score  4  [alloc != copy [ MISMATCH?  cap=[ ((entry->location.data_size)*ut8) ](R_NEWS)  reach=[ (entry->location.data_size) ] ]]  [INTERPROCEDURAL]
   r_bin_mdmp_init_directory_entry   libr/bin/format/mdmp/mdmp.c:755
   sink : r_buf_read_at (obj->b, entry->location.rva, obj->streams.comments_a, entry->location.data_size)
   taint: get_size  ->  entry->location.data_size
   thru : buf_get_size -> r_buf_size -> r_bin_mdmp_init_directory_entry
```
The relevant code here is:
```c
static bool r_bin_mdmp_init_directory_entry(struct r_bin_mdmp_obj *obj, struct minidump_directory *entry) {
    // ... 
    obj->streams.comments_a = R_NEWS (ut8, entry->location.data_size); // 1
    // ... 
    r = r_buf_read_at (obj->b, entry->location.rva, obj->streams.comments_a, entry->location.data_size); // 2
    // ... 
}
```
At 1 it allocs **entry->location.data_size** and at 2 it writes **entry->location.data_size - 1** bytes so it is fine. But the scanner did not know. However, the beauty of this hit is that it can be dismissed in about 5 seconds just from the scanner output. See:
```
cap=[ ((entry->location.data_size)*ut8) ](R_NEWS)  reach=[ (entry->location.data_size) ] ]]
```
There are a few such false positives but the good thing is that they can be triaged fast. 

### One true positive:
```
score  3  [alloc != copy [ UNKNOWN-CAP  reach=[ (r_buf_size (reply)) ] ]]  [INTERPROCEDURAL]
   gprobe_read   libr/io/p/io_gprobe.c:774
   sink : r_buf_read_at (reply, 0, buf, r_buf_size (reply))
   taint: get_size  ->  r_buf_size (reply)
   thru : buf_get_size -> r_buf_size -> gprobe_read
```
This was a bug, reported and fixed here:
- https://github.com/radareorg/radare2/issues/26411
- https://github.com/radareorg/radare2/pull/26412

# Conclusions
10/10 would do again. At the time of writing, around 4 months have passed since i've done this and i've understood the value of simplicity. When writing this i was always thinking that this shit is too simple, nothing good will come out of it. Now that i've seen what darkness comes from high complexity, i think it is good to KISS most of the time.
Some of the ideas that i've presented here ended up being quite solid and i've used them with some moderate success. I'll write some blog posts in the future about those. Untill then GF&&FO