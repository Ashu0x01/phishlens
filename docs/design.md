# Design notes

## Data flow
The analyzer parses local message bytes using Python's MIME parser. It extracts addresses, attachment metadata and candidate links without following them. A list of transparent rules emits a finding once per rule; the sum is capped at 100.

## Interview discussion
- Why is Authentication-Results untrusted? An email may contain forged headers; trust depends on the receiving server and its boundary.
- Why is offline inspection useful? It avoids accidental interaction with remote tracking and dangerous links.
- How would you improve precision? Evaluate against labeled, consented samples; tune thresholds and measure precision/recall rather than assuming every indicator is malicious.

## Next steps
Add test fixtures for malformed MIME and internationalized domains, trusted-gateway authentication provenance and privacy-aware export.
