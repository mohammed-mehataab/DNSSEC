CSE 534 - Homework 1

This submission has code and output files for Part A, Part B, and Part C.

External libraries used:
- dnspython
- cryptography (needed for DNSSEC signature validation)
- matplotlib (used for Part C plots)

How to run:
1) Part A (iterative DNS resolver)
   python3 mydig.py <domain> <type>
   Example: python3 mydig.py google.com A

2) Part B (DNSSEC resolver/validator)
   python3 mydig_dnssec.py <domain>
   Example: python3 mydig_dnssec.py verisigninc.com

3) Part C (benchmark and report)
   Option 1:
   python3 part_c.py

   Option 2:
   python3 part_c_benchmark.py

Notes:
- Part C scripts generate/update CSV, plots, and report files in this folder.
- Expected output files from Part B and Part C are included in the submission package.
