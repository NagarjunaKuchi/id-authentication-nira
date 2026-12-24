# Merge checklist

Gate 1, before review:

- [ ] Branch named `type/TICKET-slug`, linked to an open issue
- [ ] Title and commits follow `type(TICKET): summary`
- [ ] Description filled in, including evidence and AI assistance
- [ ] At most 10 files and 400 changed lines
- [ ] `build`, `unit-tests`, `lint`, `dependency-scan` and `secret-scan` pass

Gate 2, before merge:

- [ ] Approved by someone other than the author
- [ ] Review comments addressed

A review that takes more than one working day gives a warning.
