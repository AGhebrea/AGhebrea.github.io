---
layout: post
title: "Vuln research notes"
date: 2026-07-28
---

# Intro
This is a short post, I want to have a thing to point to when needed, as to not flood the comms channel with a wall of text or surprise TED talk.

# The technique
Here's how I decide what's worth reading.

I developed this on the radare2 codebase.
For now I focus on memcpy-like functions calls and write operations. The high level is this, I rank functions, with one joern script, based on number of writes, if the write is user tainted or if the write is in a loop then it is worth more points. From the ranking that results, I try to read the functions with references over a certain threshold and try to eval if they can be misused. The simplest misuse pattern is where a function behaves like memcpy. Those memcpy-like functions are passed to another script which is another scanner for danger patterns. The danger patterns scanner has only two patterns implemented, I will extend it with more because it seems like the technique is decent enough to invest more time in it. For now the scanner looks for two types of bugs, one is "alloc != copy", the other one is "computed offset or index".

## alloc != copy
Is more or less seeing if for every memcpy-like function or memory/read write if the len argument/ index is within the bounds of the alloc. I try to guesstimate in a way, e.g i've written a simplification pass that tries to normalize both the alloc expression and copy expression. The normalization is something like this:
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
The idea being that the obviously wrong copy is so hard to get wrong that I am willing to accept to not flag it. I think it will be such a rare thing to encounter that it does not matter, and the benefit that comes from a lower false positive rate outweighs the downside.

## computed offset or index 
Is the simplest pattern and it just checks if the computed offset or index is a user input tainted math expression.

There's also one off scripts to check if other danger patterns occur. E.g if a reference for a field of a struct gets held across a boundary where it should not get held. The simplest example is this:
```c
char* dst = ref->ptr;
ref->ptr = realloc(ref->ptr);
do_something(dst);
```
It doesn't have to be *realloc*, there are plenty of such functions that can be found when reading the code. 

# Conclusion

All of this being said, the best flows analyzed came when I manually marked some memcpy-like functions and reviewed usages in the codebase. Essentially the meat of the technique is trying to read code and seeing what can get misused or if I am lucky, finding obviously wrong code. The shortcuts just try to guide me to the most relevant code. I developed this because I found it really implausible to read all of radare2 codebase, I wanted a way to get to the relevant code.