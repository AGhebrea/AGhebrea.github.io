---  
layout: post  
title: "I built a scanner to save some reading time."  
date: 2026-11-26  
---  
  
# Intro  
A description of a scanner I've written and used to find some memory corruption bugs along with the story of its making.  
To put the usefulness of such a sieve in context:  
A grep for memcpy-like function calls yields 4300 hits. Approx triage time, like 80-110 hours. (approx for my read skill)  
Simple joern script to eliminate candidates where the length argument is guarded either by a call to min or by a control structure which compares length to some other value. Yielded 1800 hits. Around 30 - 50 hours triage time.  
I got it down to 250 hits and around 5 hours for triage.  
  
# The scanner:  
The actual scanner ended up looking for the **alloc != copy** pattern, I'll give another example of pattern as a freebie.  
## alloc != copy  
For every memcpy-like function call, flag if the expression for the buffer size and the expression for the copy length are not equal. I've written a simplification pass that tries to normalize both the alloc expression and copy expression. The normalization is something like this:
```c  
dst = malloc(cols*rows)  
memcpy(dst, src, rows*cols)   
```  
These expressions are considered equal.
One downside is that these are considered equal as well:  
```c  
dst = malloc(size + 10)  
memcpy(dst, src, size + 20)  
```  
alloc becomes **size**; copy becomes **size**; the algo will find **alloc == copy** and will not flag this even if it is obviously a wrong copy.  
I chose to do this to lower false positives, for example, this next pattern was prevalent in radare2 and it got flagged quite a few times.   
```c  
dst = malloc(rows*(col + 1))  
memcpy(dst, src, rows*cols)   
```  
The scanner does not do interprocedural taint analysis to figure out the alloc size. If it does not find the alloc size, it just flags it as **UNKNOWN-CAP** and I'll review it on my own. A interprocedural taint analysis pass on those would be doable with joern but there is one small quirk and I wanted the scan to be as simple as possible.
  
## computed offset or index    
Flags if the computed offset or index is a user input tainted math expression.  
```c  
buffer[user_tainted + index] = some_value  
```  
The idea has merit but this one is a chatty scanner and needs to be improved. One simple improvement is to check if the **user_tainted** is checked in some way in a control structure which guards the block. The options are truly endless.  
  
# Context && Story:  
This is the story of how I ended up writing the **alloc != copy** scanner.  
  
As you can see from the previous blog post, I've tried out fuzzing. Had some results, came to some conclusions, yet I wanted more.  
Specifically more control over what I find. You start fuzzing and you get whatever, OOB R/DF/UAF/OOB W, who knows ?   
Immagine that I knew nothing about doing VR, and wanted to learn. what better way than actually doing it ?  
I knew that writing past the end of a buffer can cause unexpected behavior and lead to issues, very cool stuff, however, at the time, I did not really know how to go about finding those bugs in real code. radare2 has like 1.1M SLOC. **_Where bugs ?_**  
  
I wanted to focus on OOB Writes, specifically incorrect usage of memcpy-like functions. Capacity of buffer should be smaller than the length argument. The naive thing that I tried was to list all memcpy-like functions that had user tainted length parameter. I got a lot of hits, I did not record how many. The verification process was quite brutal, I immagine that is what assembly line work feels like.  
  
## Code comprehension saga  
After the naive attempt I tried to do something relatively more methodical.  
I was searching for functions that can be misused and for their wrong usages. It might sound vague but that was my ojective and the results are as you'd expect.  
An example, if a reference for a field of a struct gets held across a **_forbidden_** boundary. See:  
```c  
char* dst = ref->ptr;  
ref->ptr = realloc(ref->ptr, nsize);  
do_something(dst);  
```  
By stumbling aimlessly trough te code [I found another bug](https://github.com/radareorg/radare2/issues/25982), however it was not security relevant because I did not focus on user influenced behavior. The method was something like: take top used structs, look at code that handles them, think about misuse patterns and then try to find usages using joern or the lang server.   
  
While doing manual auditing I started understanding that reading code at around 200SLOC per hour makes this very, very time consuming. Eventually I ended up dropping it to focus on a smaller niche. Now that I have the privilege of hindsight, I can write a better resolution. The final verdict, at the time, was that it went too slow and it was not worth the effort. A lot of researchers read code and find bugs, so the technique obviously has merit in the right hands. What I was lacking was a focus point, something specific to search for. An idea was born, over the time it has matured and the current version is that I want to minimize the amount of code that I'll read, to focus only on the relevant code, the buggy code. For that I need to define exactly what I am looking for. The more clearly defined the target is, the more potential for finding desired patterns using code cartography, software recon, architecture recovery, program comprehension techniques. The scanner I ended up writing was the result of this.  
  
I had a small tangent where I was thinking that functions that expand data such as decompression, unpacking, decoding && hex conversion routines have more potential for having out of bounds writes. However if I focus on finding the smallest operations that are wrong I can cast a wider net, and not have to do SW recon for specific functionalities.    
  
## Function ranking  
I also tried ranking the functions by cyclomatic complexity and write complexity (you'll find out what I am referring to someday), to give us a list of potentially buggy functions to audit. The list was like 500 functions and the code was, indeed complex, hard to read. I eventually used this in an LLM audit pass and the result was OK, it did what I needed it to do. There'll be a blog about that as well ;).  
  
## The threshold  
The event which lead to the actual scanner.  
Think about the standard memcpy signature, **_memcpy(dst, src, len)_**, I wanted to find usages where **dst** buffer capacity <= **len**. I was thinking of implementing some sort of range analysis in order to find bad usages of memcpy-like functions. Proper range analysis was a bit too complex for my tolerance. I thought, if I figure out alloc size, write size and max size, I could then flag dubious examples based on strings alone. I did not implement max size. Nor does my write size and alloc size resolve to a range, like in range analysis. I just compare expressions as strings and flag them for future review.  
  
Since I relied on memcpy-like functions in the **alloc != copy** scan, I wanted to find as many such functions in the code. What I ended up doing was write a joern query to find them. A sort of code cartography technique.  
The substance of the query for finding memcpy-like functions is to look at the parameters of the functions, if one is used as source and another as destination in a copy loop, or if they are passed as arguments to a memcpy-like function, that function will be flagged.  
  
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
Usage of memcpy is safe but it is what I was looking for.  
  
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
At 1 it allocs **entry->location.data_size** and at 2 it ends up writing **entry->location.data_size** bytes so it is fine. The scanner resolves **_R_NEWS (ut8, entry->location.data_size);_** to the the string "**ut8 * entry->location.data_size**" and it compares it to **entry->location.data_size**. This is a false positive but the beauty of this hit is that it can be dismissed in about 5 seconds just from the scanner output. See:  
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
- [Issue on github](https://github.com/radareorg/radare2/issues/26411)  
- [PR on github](https://github.com/radareorg/radare2/pull/26412)  
  
The gist of the bug is that while the caller provided buffer capacity, the callee disregarded the buffer cap and the actual copy size came from the reply of the gprobe device.  

# Conclusions  
10/10 would do again. At the time of writing, around 4 months have passed since I've done this and I've understood the value of simplicity. When working on this I was always thinking that this is too simple, nothing good will come out of it. Now that I've seen what darkness comes from high complexity, I think it is good to KISS most of the time.  
Some of the ideas that I've presented here ended up being quite solid and I've used them with some moderate success. There's also lots of room for improvement. I'll write some blog posts in the future about those.  