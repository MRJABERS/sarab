# Results, with the first scores

Sarab's author writes both the tricks and the checks, so a perfect score on his own examples proves little. This page
says how each number was made, and keeps the first score of each exam, before anything was fixed.

## An exam with other tricks

`tools/holdout.py` makes 440 examples in 11 families: hidden characters, direction characters, right-to-left marks,
lookalike letters, 17 ways to write a character as a code, mail headers, other digits, odd spaces, terminal codes,
smuggled messages and fake web addresses. They were written before anyone looked at how Sarab does on them.

| | Noticed |
|---|---|
| Version 0.7.0 | 276 of 440 |
| 0.8.0, **first score**, before looking at the misses | **332 of 440** |
| 0.8.0 after fixing what it missed | 434 of 440 |
| 0.8.0 after the fixes, with other random choices (`--seed 7`) | 433 of 440 (0.7.0: 290) |
| 0.9.0 | 437 of 440 (`--seed 7`: 438) |

Only the bold line is an exam. After the fixes these examples are practice, like all the others. The same person wrote
the examples and the checks, so even the first score is kinder than a stranger would be.

Still missed: a Greek letter at the end of an ordinary word (`reporτ`), a word with Cyrillic, Armenian and Greek
letters in it at once, and one rare blank (U+3164) after `certutil`.

## A second exam, for 0.9.0

`tools/holdout2.py` makes 480 examples in 12 new families: more codes, commands in base64, false system folders, tag
characters, variation selectors, direction characters outside program names, signs on top of letters, whole words in
other letters, characters that end a text early, account names, numbers, and web addresses.

| | Noticed |
|---|---|
| Version 0.7.0 | 297 of 480 |
| Version 0.8.0 | 304 of 480 |
| 0.9.0, **first score**, before looking at the misses | **304 of 480** |
| 0.9.0 after fixing what it missed | 449 of 480 |
| 0.9.0 after the fixes, with other random choices (`--seed 20270108`) | 438 of 480 |

At least one example is no trick at all: a random choice left `C:\Windows\System32\svchost.exe` as it was. It counts as
missed. Not noticed on purpose, because ordinary text looks the same: `\2066` (a folder can have that name), `U+200F`
written out, flags in a row, a middle dot between words, a normal space after `Program Files`, and a space from a web page
(U+00A0) after an account name. Still missed: Greek letters such as η in an English word.

The fixes also found something real. In a public recording of an attack, a file named with U+202E and `cod.3aka3.scr`
had been written to the log as misread bytes (`â€®`). Version 0.8.0 read that log and said nothing. Now it gives 273
findings.

## Harmless Arabic, Persian and Urdu

`tools/benign.py` makes 2,016 events: documents, programs, dates, web requests, mail, commands and Windows messages,
each in 3 log forms. They are made up, but use the invisible characters that real typing has.

| | False alarms |
|---|---|
| Version 0.7.0 | 72 |
| 0.8.0, **first score** | **110** (reading HTML codes caused new ones) |
| 0.8.0 after the fixes | 0 |

`tools/corpus.py` puts 20,000 more together from parts: names, copies and screenshots as Arabic Windows, Macs and phones
name them, installers, dates, web and mail logs, copy commands, and messages of business programs.

| | False alarms |
|---|---|
| 0.9.0, **first score** | **697**, all from the check "Names may appear swapped" (low) |
| 0.9.0 after the fixes | 191, the same check |
| 0.9.0, three other seeds with 25,000 events each | 264, 272 and 267, the same check |

| 1.0.0 | **0** |
| 1.0.0, five other seeds with 25,000 events each, two of them never used before | 0 |

The 191 were ordinary copies and renames of two Arabic names. They are hard to read, but nothing in them is disguised. The
trick that this check is for wipes a folder, so 1.0.0 only looks at commands that delete files. No exam score fell.

**What changed for right-to-left marks.** An Arabic name with a mark before `.exe` was always reported. Now Sarab
draws the name with and without the mark, in both reading directions. If nothing moves, the mark is ordinary. If
anything moves, or the name has a second ending such as `.pdf`, it is still reported.

These are not real logs. False alarms on real Arabic logs are still not measured.

## Older tests, repeated for 0.9.0

| Test | Result |
|---|---|
| 4,535 variants of the 15 tricks, Sarab's rules | 4,535 |
| the same in 4 log forms, the scanner | 18,140 of 18,140 |
| 1,746 made-up harmless events in 11 languages | no false alarms |
| 77,503 real words and dates from Windows' language settings | 1 false alarm |
| Each of Unicode's 149,123 characters inside `powershell` | all noticed |
| 51 normal events chosen because they look like a trick | 1 finding, "low" (0.7.0: 2) |

**Real records.** Version 0.9.0 read the same 2,103,546 records in 682 files as 0.8.0, from two public collections
recorded in attack labs (not part of the repository). It reported findings in 4 files, all part of real attacks:

- a file named with U+202E, written to the log as misread bytes. 0.8.0 missed it;
- the false folder `C:\Windows \System32`, used to get around a Windows safety question, as an `.evtx` file and again in a
  CSV of the same events. 0.8.0 missed both;
- 6 lines of a web attack with wide dots, `/%uff0e%uff0e/`.

There were no false alarms. Another 14 files were skipped because they are not logs. Sarab was corrected on these same
records, so this is not a blind test.

## Speed and memory

`python tools/benchmark.py --size 8` on one Windows 11 laptop, one process, Python 3.12, half of the events in Arabic.
The numbers of another computer will differ; the comparison is what counts.

| File | 0.8.0 | 0.9.0 | Most memory, 0.8.0 and 0.9.0 |
|---|---|---|---|
| Starting | 0.98 s | 0.44 s | 49 and 35 MB |
| JSON lines | 1.82 MB/s | 1.68 MB/s | 49 and 35 MB |
| JSON, one list | 2.26 MB/s | 2.08 MB/s | 163 and 153 MB |
| CSV | 1.55 MB/s | 1.41 MB/s | 48 and 35 MB |
| Text | 1.22 MB/s | 1.08 MB/s | 49 and 35 MB |
| Text in `.gz` | 1.19 MB/s | 1.08 MB/s | 49 and 35 MB |
| `sarab watch`, a long log | 1.06 MB/s | 1.25 MB/s | 53 and 54 MB |

0.9.0 looks for more, so it reads 7 to 13% slower. The two public collections (5.4 GB) took 11 minutes with 14 processes.
One big JSON list needs more memory than the others: 146 MB for a 4 MB file and 171 MB for a 16 MB file, in 0.8.0. Larger
ones were not measured.

Hostile files, each tested on every change (`tests/test_limits.py`):

| File | 0.7.0 | 0.8.0 |
|---|---|---|
| 0.3 MB `.gz` that grows to 300 MB in one line | 902 MB of memory | stopped, with a message |
| An event with 40,000 spaces next to a hash | 13 seconds, and 4 times that for twice as many | 0.01 seconds, even for 99,000 |
| A line that starts like a PDF, in `sarab watch` | skipped without a word | checked |
| One open quote in a CSV | hid the next 10 MB | every line is checked |
