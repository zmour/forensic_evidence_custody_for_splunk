[timestamping]
enabled = <boolean>
* Request an RFC 3161 trusted timestamp for every sealed manifest. Only the SHA-256 hash is sent.
* Best effort: if the authority cannot be reached the pack is still sealed, with tsa_status=unavailable.
* Default: 1
url = <string>
* RFC 3161 Time-Stamping Authority endpoint.
* Default: https://freetsa.org/tsr
timeout = <integer>
* Seconds to wait for the authority.
* Default: 5
