# Translating error messages

oauthkit does not carry translations of its error messages and hints. It
defines the
[`i18n.MessageCatalog`](https://pkg.go.dev/github.com/opensecurity-dev/oauthkit/i18n#MessageCatalog)
interface so you can supply your own, and `Config.MessageCatalog` takes your
implementation. `i18n.NewDefaultMessageCatalog` builds a simple catalog from
per-language bundles.

## Message keys

A catalog looks messages up by one of three kinds of key:

1. **The error code**, the value of `RFC6749Error.ErrorField`, such as
   `invalid_request`. Most errors oauthkit produces have one.
2. **A hint ID** passed to `RFC6749Error.WithHintIDOrDefaultf`. Few hints use
   an ID today; more will over time.
3. **The format string** passed to `RFC6749Error.WithHint` or
   `RFC6749Error.WithHintf`. Most hints are written this way, and a catalog can
   use the format string itself as the key.

[`i18n_test.go`](https://github.com/opensecurity-dev/oauthkit/blob/main/i18n/i18n_test.go)
contains an example catalog.

## Building a message file

oauthkit does not yet generate a message file. To build one, extract the three
kinds of key from the source: the error codes, the hint IDs and the hint
format strings.
