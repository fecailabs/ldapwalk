# ldapwalk

A dependency-free LDAP enumeration and filter injection prober. ldapwalk speaks
raw LDAPv3 BER over plain TCP with zero third-party dependencies, hand-rolling the
wire format the way low-level protocol tooling should: anonymous and simple binds,
base and subtree searches, root DSE discovery, directory walking, and a structural
filter injection corpus that diffs entry counts and result codes against an
unmodified baseline. Written in Go, it ships as one static binary.

## Features

- Hand-rolled BER codec: TLV encode and decode, short and long-form lengths,
  two's-complement integers, a streaming reader for concatenated wire messages and
  a walker for nested content, with a 16 MiB message size guard.
- LDAPMessage envelope encode and decode with message id echo, protocol op tag
  switching, RFC 4511 controls tolerance and unsolicited message (id 0) skipping.
- Anonymous and simple binds against LDAPv3 (version field 3), BindResponse
  parsing with the full RFC 4511 result code table including `invalidCredentials`.
- RFC 4515 filter parser and encoder covering equality, presence, substrings
  (initial/any/final), `&`, `|` and `!`, with `\XX` hex escape decoding and
  canonical re-rendering that round trips byte-for-byte.
- SearchRequest encoding for base, single-level and whole-subtree scopes with
  attribute selection and size limits; SearchResultEntry and SearchResultDone
  parsing into typed structs.
- Raw TCP client with per-operation deadlines, id-matched response reads and
  clean unbind on exit.
- RFC 4515 value escaping of `*` `(` `)` `\` and NUL (`escape` mode).
- Structural filter injection corpus (`probe` mode): baseline equality, suffix,
  prefix and substring wildcards, bare wildcard presence, plus `breakout-and`,
  `breakout-or` and prebuilt `)(|(` or-injection variants derived from the value
  itself, each sent as a well-formed BER SearchRequest and diffed against the
  baseline by result code and entry count.
- `rootdse` mode surfacing namingContexts, supportedLDAPVersion, vendorName and
  vendorVersion from the root DSE.
- `hexdump` mode printing the exact BER bytes of an encoded filter for wire
  debugging.
- Human-readable and JSON output; `-o` writes either form to a file.

## Install

```bash
go install github.com/fecailabs/ldapwalk@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/ldapwalk
cd ldapwalk
go build -o ldapwalk .
```

## Usage

Print the root DSE of a directory server (anonymous bind, base object search):

```bash
ldapwalk rootdse --host 10.0.0.1 --port 389
```

```
 _       _         _ __  __    __        _       _
| |   __| |  __ _ | '_ \ \ \  / /  __ _ | |     | | __
| |  / _` | / _` || .__/  \ \/ /  / _` || |     | |/ /
|_|  \__,_| \__,_||_|      \  /   \__,_||_|     |   <
                            \/                  |_|\_\
        github.com/fecailabs  v0.1.0
dn:
namingContexts: dc=corp,dc=local
supportedLDAPVersion: 3
vendorName: FakeDirectory
vendorVersion: FakeDirectory 1.0

count: 1
```

Walk a subtree with a filter, optionally authenticated:

```bash
ldapwalk walk --host 10.0.0.1 -b "dc=corp,dc=local" -f "(objectClass=person)" -l 100
ldapwalk walk --host 10.0.0.1 -b "dc=corp,dc=local" -D "cn=admin,dc=corp,dc=local" -w s3cret
```

```
dn: cn=ada,dc=corp,dc=local
uid: ada
objectClass: person

dn: cn=grace,dc=corp,dc=local
uid: grace
objectClass: person

dn: cn=admin,dc=corp,dc=local
uid: admin
objectClass: person

count: 3
```

Emit the same walk as JSON (`-o file.json` writes it to disk instead):

```bash
ldapwalk walk --host 10.0.0.1 -b "dc=corp,dc=local" -f "(uid=ada)" --json
```

```json
{
  "count": 1,
  "entries": [
    {
      "dn": "cn=ada,dc=corp,dc=local",
      "attributes": [
        {
          "name": "uid",
          "values": [
            "ada"
          ]
        },
        {
          "name": "objectClass",
          "values": [
            "person"
          ]
        }
      ]
    }
  ],
  "resultCode": 0,
  "truncated": false
}
```

Probe a filter assembly point for injection: ldapwalk builds the server-side
effect of each classic injection against a naive `(uid=INPUT)` template and
reports result code and entry count differences versus the unmodified filter:

```bash
ldapwalk probe --host 10.0.0.1 -b "dc=corp,dc=local" -a uid -v "admin)(uid=*"
```

```
probe 127.0.0.1:10389 base dc=corp,dc=local attribute uid value admin)(uid=*
label                filter                                         result                 entries  delta
baseline-equality    (uid=admin\29\28uid=\2a)                       success                      3      -
suffix-wildcard      (uid=admin\29\28uid=\2a*)                      success                      4     +1
prefix-wildcard      (uid=*admin\29\28uid=\2a)                      success                      4     +1
substring            (uid=*admin\29\28uid=\2a*)                     success                      4     +1
bare-wildcard        (uid=*)                                        success                      4     +1
breakout-and         (&(uid=admin)(uid=*))                          success                      4     +1
breakout-or          (|(uid=admin)(uid=*))                          success                      4     +1
6 of 6 variants diverged
```

A row diverges when its entry count differs, its result code differs, or the
server rejected the request; any divergence means the backend treats the value
differently from the baseline and is worth investigating. A quiet run prints
`no divergent variants`.

Print the RFC 4515 escaped form of a value:

```bash
ldapwalk escape -p 'ad*(min)\":\"'
```

```
ad\2a\28min\29":"
```

Print the BER encoding of an encoded filter for wire debugging:

```bash
ldapwalk hexdump -f "(uid=admin)"
```

```
filter (uid=admin)
length 14
hex a30c0403756964040561646d696e
```

### Modes

| Mode | Description |
| --- | --- |
| `rootdse` | Anonymous bind plus a base object search of the root DSE |
| `walk` | Bind and enumerate entries under a base DN with a filter |
| `probe` | Send the structural injection corpus and diff against the baseline |
| `escape` | Render a value in RFC 4515 escaped form |
| `hexdump` | Print the BER bytes of an encoded filter |

### Options

| Flag | Description |
| --- | --- |
| `--host` | LDAP server host |
| `--port` | LDAP server port (default 389) |
| `-b` | Base DN for search |
| `-f` | RFC 4515 filter string (default `(objectClass=*)`) |
| `-D` | Bind DN, empty for anonymous bind |
| `-w` | Bind password |
| `-l` | Entry size limit sent as sizeLimit |
| `-t` | Operation timeout in seconds (default 5) |
| `-a` | Attribute for probe mode |
| `-v` | Value for probe mode |
| `-p` | Payload for escape mode |
| `--json` | Write results as JSON |
| `-o` | Write output to a file |
| `-q` | Suppress the banner |
| `-nc` | Disable coloured banner |
| `-version` | Print the version and exit |

## How it works

ldapwalk hand-rolls the LDAPv3 wire protocol in `internal/ber`. Every LDAP
message is a BER TLV: a one-byte tag, a length (short form below 128 bytes, long
form `0x81..0x84` prefix otherwise) and content. An anonymous bind is the 14
bytes `300c020101600702010304008000` — a SEQUENCE wrapping message id 1 and a
`[APPLICATION 0]` BindRequest with version 3, empty DN and empty simple
credentials. A root DSE search is a `[APPLICATION 3]` SearchRequest with base
DN `""`, scope `baseObject` and the present filter `(objectClass=*)`, encoded as
context-primitive tag `0x87`. Filters map to BER tags: `&` is `0xa0`, `|` is
`0xa1`, `!` is `0xa2`, equality `0xa3`, substrings `0xa4` (with `0x80` initial,
`0x81` any, `0x82` final parts) and presence `0x87`.

The client speaks plain TCP: it writes encoded `LDAPMessage`s and streams
responses back through the BER reader, matching message ids, accumulating
`[APPLICATION 4]` SearchResultEntries until the `[APPLICATION 5]`
SearchResultDone arrives, then sends an unbind. The `probe` corpus is built
structurally rather than as text: injection values such as `admin)(uid=*` are
decomposed into the filter a vulnerable concatenating application would produce
server-side, so every variant is a well-formed BER SearchRequest that a real
directory must answer — divergences in result code or entry count are the signal.

## Test evidence

Every feature above is backed by offline, deterministic tests (`go test ./...`,
no network beyond loopback, no third-party dependencies):

| Area | Tests |
| --- | --- |
| BER codec | `internal/ber`: TestEncodeIntegerVectors, TestIntegerRoundTrip, TestOctetStringRoundTrip, TestLengthLongForm, TestSplitRejectsShortAndTrailing, TestSplitRejectsOverlongDeclaration, TestSplitRejectsIndefiniteLength, TestAnonymousBindRequestVector, TestBaseObjectSearchRequestVector, TestReaderConcatenatedTLVs, TestReaderRejectsOversizedLength, TestWalkerNestedIntegers, TestWalkerRejectsWrongTags |
| Message envelope | `internal/message`: TestEncodeEchoesMessageIDAndTag, TestEncodeAnonymousBindVector, TestUnbindVector, TestDecodePartsIgnoresControls, TestDecodeRejectsNonSequence, TestDecodeRejectsMissingOp, TestDecodeRejectsShortData, TestDecodeRejectsNonIntegerID |
| Binds and result codes | `internal/bind`: TestAnonymousEncodeVector, TestSimpleEncodeVector, TestSimpleEncodeMultibytePassword, TestParseResponseInvalidCredentials, TestParseResponseSuccessVector, TestParseResponseWithMatchedDN, TestParseRejectsWrongTag, TestParseOpRejectsTruncated, TestResultNames |
| Filters, requests, entries | `internal/search`: TestFilterEncodeEquality, TestFilterEncodePresent, TestFilterEncodeOrCompound, TestFilterEncodeAndNotCompound, TestFilterEncodeSubstringVectors, TestFilterStringForms, TestParseForms, TestParseHexEscapes, TestParseRejectsMalformed, TestParseStringRoundTrip, TestValidAttribute, TestRequestEncodeBaseVector, TestRequestEncodeSubtreeVector, TestRequestAttributeSelection, TestRequestSizeLimitVector, TestScopeString, TestParseEntryFixture, TestParseEntryFromMessage, TestParseEntryMultiValuedFixture, TestParseDoneFixture, TestParseEntryRejectsWrongTag, TestParseEntryRejectsBadValueSet, TestEntryGetCaseInsensitive |
| TCP client | `internal/client`: TestWalkAgainstFakeServer, TestRootDSEAgainstFakeServer, TestBindInvalidCredentials, TestSearchDoneErrorCode, TestSearchSkipsUnsolicitedMessages, TestBindTimeoutAgainstSilentServer, TestDialRefused |
| Value escaping | `internal/escape`: TestEscapeKnownVectors, TestEscapeNeverProducesRawSpecials, TestEscapePreventsFilterCollisions |
| Injection corpus | `internal/probe`: TestVariantsShapePlainValue, TestVariantsBreakoutValue, TestVariantsBreakoutWildcards, TestVariantsPrebuiltOrInjection, TestVariantsAllEncode, TestVariantsRoundTripThroughParser, TestRunAgainstFakeServer, TestDivergentFiltersQuietVariants |
| Output rendering | `internal/output`: TestEntriesText, TestEntriesTextEmpty, TestEntriesTextTruncated, TestEntriesJSONShape, TestEntriesJSONTruncated, TestEntriesJSONEmptyIsEmptySlice, TestJSONEndsWithNewline, TestProbeTextLayout, TestProbeTextNoDivergence, TestProbeJSONShape |
| CLI | `internal/cli`: TestParseWalkDefaults, TestParseProbeFlags, TestParseVersion, TestParseRejectsUnknownMode, TestParseRejectsNoArgs, TestParseRequiresModeInputs, TestParseRejectsBadProbeAttribute, TestRunEscapeMode, TestRunEscapeJSON, TestRunEscapeToFile, TestRunHexdumpMode, TestRunHexdumpJSON, TestRunHexdumpRejectsBadFilter, TestRunVersion, TestRunUnknownModeExitCode, TestRunEscapeMissingPayloadExitCode |
| Banner | `internal/banner`: TestRenderPlainContainsArtAndTag, TestRenderColorWrapsArt, TestArtShape |

## Scope

ldapwalk is for authorised security testing and research. Only use it against
systems you own or are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
