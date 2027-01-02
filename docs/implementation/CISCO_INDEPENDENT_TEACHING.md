# Independent ASA parser-only teaching and owner controls

Three reviewed lexical branches can be exercised with independently authored
synthetic inputs: numbered-protocol ASA 106023 without a reporting host, ASA
106100 interval-with-host, and ASA 106100 interval-without-host. The
[official Cisco ASA syslog reference](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/syslog-messages-101001-to-199021.html)
describes the message IDs, protocol and access-list interval concept. The
fixtures intentionally exercise only the previously reviewed lexical subset,
not every vendor variant. No real corpus rows, original identities or
withheld input fields are read to generate this material.

The generator uses a separate owner-private seed and independently declared
synthetic fixture facts. All addresses are documentation-network addresses;
all names, ports, counters, hash spellings and local times are synthetic.
The training lane, validation lane and separate owner-local blind-control
lane are domain-separated. A fixture oracle declares expected capture
lexemes before the candidate is evaluated. It does not derive expected output
from a parser. Each owner-control lane includes a positive, boundary,
cross-family candidate-only rejection and malformed trailing-input negative.
No normalization, taxonomy, timezone or SIEM semantics are asserted.

The generic F05 literal-template mode requires a whitespace delimiter after
a multi-word capture. Because the hostless timestamp is followed by a colon,
the reviewed owner contract captures date_local (the exact three-word date)
and clock_local (the exact time token) separately; hostful examples use the
same representation. Fixed markers are lexical framing. The test-only
reference grammar uses the existing generic F05 codec and is not installed
or supplied to a model.

The unreviewed long comma-delimited event grammar remains **blocked**.
[Official Cisco connection/security-event field descriptions](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html)
are insufficient to establish the exact target legacy wire framing, field
order and escaping. This slice does not infer a parser from withheld event
fields or use a permissive catch-all. Obtain separately documented,
independently reviewed exact wire grammar or a deliberately authored
non-corpus synthetic fixture contract before implementing this branch.

## Private local generation

Use an existing private parent directory (mode 0700) and a private owner seed
file (0600, 16–256 bytes). Create a fresh output directory:

    PYTHONPATH=src python -m ares_core.cisco_independent_teaching \
      --seed-file "$PRIVATE_SEED" --output-dir "$PRIVATE_NEW_OUTPUT" \
      --approve-local-generation

The owner manifest separately pins the generated teaching file, local
validation controls, local blind controls and the capture contract per
branch. Output classification is independently_authored_synthetic_fixture_candidates;
the manifest explicitly sets owner_egress_approval to false. It is not a
projection of real train/heldout material, a synthetic fixture ingestion
approval, or an external provider authorization. Do not send the manifest's
control files or private seed to the model. A separate exact owner review and
authorized synthetic material binding must select only teaching bytes for any
future model run. Reuse an existing parser if it passes the new independent
controls; do not activate an overlapping duplicate simply because the branch
has independent examples.

Run the local tests:

    PYTHONPATH=src:tests python -m unittest -v test_cisco_independent_teaching

The Python reference test exercises the actual existing F05 parser control
engine with test-only reviewed rules, all control categories and already
present peer parsers. The native parity test requires an actual compatible
built ARES Runtime via ARES_RUNTIME_BIN. Neither test performs a model request
or installs a parser release.
