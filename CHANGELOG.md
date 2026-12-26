# Changelog

## 0.1.0 - 2026-12-26

Initial release.

- Hand-rolled BER TLV codec with streaming reader, nested walker, short and long
  form lengths and 16 MiB message size guard.
- LDAPMessage envelope encode and decode with message id echo, protocol op tag
  switching, controls tolerance and unsolicited message skipping.
- Anonymous and simple bind requests, BindResponse parsing with the RFC 4511
  result code table.
- RFC 4515 filter parser and encoder covering equality, presence, substrings,
  and, or and not, with hex escape decoding and canonical re-rendering.
- SearchRequest encoding for base, single-level and whole-subtree scopes with
  attribute selection and size limits; SearchResultEntry and SearchResultDone
  parsing.
- Raw TCP client with per-operation deadlines, id-matched response reads and
  clean unbind.
- RFC 4515 value escaping of `*` `(` `)` `\` and NUL.
- Structural filter injection corpus with baseline, wildcard, bare wildcard and
  breakout variants, diffed by result code and entry count.
- rootdse, walk, probe, escape and hexdump modes with text and JSON output.
