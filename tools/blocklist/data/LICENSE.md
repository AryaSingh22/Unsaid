# License of `xato-net-10-million-passwords-100000.txt`

Checked on 2026-12-09 (S29, D-082).

**File.** The 100,000 most common passwords from Mark Burnett's "10 million passwords" set,
one per line, most common first. Taken unchanged from SecLists:
`Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt` at commit
`71e15663e90f800cfe7b48dd321387537316fb6a` (`master` on the retrieval date).
SHA-256 `1472aafa2561df5e3293aee252aee3ca660c12b399a283cf808bb01b39be388b`, 781,879 bytes,
100,000 lines, ASCII only, LF line endings. The builder refuses to run if the hash differs
(`source.json`).

**Licenses.**

1. *SecLists* (the repository that distributes the file) is under the MIT License,
   "Copyright (c) 2018 Daniel Miessler" (<https://github.com/danielmiessler/SecLists/blob/master/LICENSE>).
   The license text is reproduced below, as MIT requires.
2. *The data.* Mark Burnett published the 10-million set in February 2015 ("Today I Am
   Releasing Ten Million Passwords",
   <https://medium.com/xato-security/today-i-am-releasing-ten-million-passwords-b6278bbe7495>)
   and released it to the public domain in his own words, as reported at the time (for example
   TechCrunch, 2015-02-10; Computerworld). The SecLists README for the folder links to his
   original post and states no other terms. The archived copy on xato.net could not be fetched
   during S29, so the public-domain statement is recorded from the Medium post and press reports.

**Content note.** The entries are passwords that appeared in public breach dumps, without
usernames or domains. Unsaid uses them only as a blocklist: hashed, sorted and committed to a
Merkle root. The text list ships in this repository so that the root can be rebuilt and checked.

---

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
