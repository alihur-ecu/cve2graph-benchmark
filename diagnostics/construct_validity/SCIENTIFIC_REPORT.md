# Construct-validity diagnostic: source-published paths versus CTID KEV labels

Study status: follow-up diagnostic. The scoring rules were fixed before the
scoring run and were informed by earlier exploratory findings. CTID agreement is not operational correctness.

## Reconstruction gate

Locked Task 3 reconstruction recovered the archived funnel `2,000 -> 1,565 -> 623`
and matched all 623 archived gold-set sizes. Interpretation proceeded only after
that check.

## Primary population

CTID KEV contains 419 CVEs, all present in snapshot KEV catalog 2026.05.22.
Of these, 204 have CVE year >= 2023. The primary evaluable population is the
201 CVEs with a numeric snapshot NVD CWE.

The other three 2023+ CTID CVEs are `CVE-2025-2783`, `CVE-2025-3928`, and
`CVE-2025-43200`. Each is present in snapshot NVD as `Analyzed`, but the only
weakness value is `NVD-CWE-noinfo`. CIRCL likewise supplies no numeric CWE.
None is locked-eligible. They remain outside path reconstruction.

KEV 2023+ contains 562 CVEs. The 358 KEV 2023+ CVEs without CTID mappings are
outside this diagnostic.

## RQ1. Structural coverage

On the primary 201 CVEs:

| Stage | Count | Rate | Wilson 95% |
| --- | ---: | ---: | --- |
| Numeric snapshot CWE | 201 | 1.000 | 0.981–1.000 |
| Reaches CAPEC | 159 | 0.791 | 0.730–0.842 |
| Complete enterprise path | 66 | 0.328 | 0.267–0.396 |

Attrition after CWE assignment is 42 CVEs with no CAPEC bridge (0.209,
0.158–0.270) and 93 CVEs that reach CAPEC but no live enterprise ATT&CK ID
(0.463, 0.395–0.532). All 93 of the latter have CAPEC patterns with no ATT&CK
`Taxonomy_Mapping`.

Coverage is concentrated by weakness class. CVEs whose snapshot CWE set contains
`CWE-94` have a complete path in 14/14 cases. CVEs containing `CWE-787`,
`CWE-502`, `CWE-22`, or `CWE-416` have complete-path rates of 0/19, 0/13, 0/10,
and 0/10. `CWE-78` reaches CAPEC in 16/16 cases and a live technique in 1/16.

The snapshot CAPEC file is version 3.9 dated 2023-01-24, while enterprise ATT&CK
is 19.1. CAPEC gold mappings publish 189 technique IDs, of which 179 are live
enterprise IDs. Ten CAPEC gold IDs are not live in enterprise 19.1, including
revoked `T1562.*` entries and ICS `T1513`. Nineteen primary CVEs have at least
one such non-live CAPEC mapping; none of those 19 loses its path solely for that
reason.

## RQ2. Conditional agreement

Unconditional overlap mixes missing paths with disagreement. Conditional
agreement is scored only on the 66 complete paths.

Version-aligned exact matching, conditional on a complete path:

| Label set | n | Any overlap | Wilson 95% | Mean Jaccard | Mean recall |
| --- | ---: | ---: | --- | --- | --- |
| Exploitation | 66 | 1/66 = 0.015 | 0.003–0.081 | 0.002 (0.000–0.006) | 0.015 (0.000–0.045) |
| Primary impact | 60 | 3/60 = 0.050 | 0.017–0.137 | 0.019 (0.000–0.055) | 0.042 (0.000–0.100) |
| Secondary impact | 28 | 1/28 = 0.036 | 0.006–0.177 | 0.004 (0.000–0.012) | 0.018 (0.000–0.054) |
| Union | 66 | 5/66 = 0.076 | 0.033–0.165 | 0.012 (0.001–0.029) | 0.025 (0.005–0.049) |

Unconditional union overlap is 5/201 = 0.025 (Wilson 0.011–0.057). Exact set
match is 0/66 for union and exploitation. The only exact set match is
`CVE-2023-44487`, whose path and primary-impact label are both `{T1499}`.

Parent-level union overlap is 8/66 = 0.121 (Wilson 0.063–0.221). The three
parent-only cases are `CVE-2023-26360` (`T1505.005` versus `T1505.003`),
`CVE-2024-20439` (`T1552.001` versus `T1552`), and `CVE-2025-49706`
(`T1505.003` versus `T1505`).

Mean complete-path size is 5.98. Mean aligned CTID union size on those CVEs is
3.20. Mean path precision against the union is 0.021 (0.002–0.054). The path
sets are broader than the curated labels and still recover few of them.

The five exact union agreements are:

- `CVE-2023-23397`: primary impact `T1550.002`
- `CVE-2023-44487`: primary impact `T1499`; exploitation label `T1190` is missed
- `CVE-2023-46805`: secondary impact `T1505.003`
- `CVE-2024-4978`: exploitation `T1195.002`
- `CVE-2025-48928`: primary impact `T1555`

## RQ3. Mapping role

Exploitation agreement is lower than primary-impact agreement. On complete
paths, 23/66 CVEs carry exploitation label `T1190`, and none of those paths
contains `T1190`. The single exploitation hit is `T1195.002` on a malicious-code
CVE (`CWE-506`), a supply-chain technique that CAPEC does publish.

A path that recovers an impact technique while missing the exploitation
technique is an impact overlap and an exploitation miss. Pooling the roles
would hide that distinction.

## RQ4. Predictive recovery

Saved Phase 26 top-10 lists exist for 5 of the 14 locked-test CTID CVEs. Those
five are the Task 3 cases. Union overlap with the saved top-10 is 1/5
(`CVE-2023-44487`, `T1499`). Exploitation overlap is 0/5. On `CVE-2023-23397`,
the reconstructed path contains `T1550.002` and the saved top-10 does not.

These counts are a case series. They are not comparable to Task 3 Hits@10
0.303. Phase 27 rankings were not archived, and reconstruction was not
attempted because the archived Phase 27 scripts load Neo4j.

## RQ5. Systematic gaps

`T1190` is absent from the snapshot CAPEC XML and from CAPEC gold mappings. It
appears as an exploitation label on 68/201 primary CVEs and 23/66 complete-path
CVEs. It appears in 0/66 primary complete paths and 0/3,167 locked-eligible
complete paths.

The gap is broader than `T1190`. Of 112 distinct aligned CTID techniques on the
primary population, 63 are absent from CAPEC gold (0.563, Wilson 0.470–0.651).
Of 34 exploitation techniques, 20 are absent (0.588, 0.422–0.736), including
`T1190` (68 CVEs), `T1068` (35), `T1203` (21), `T1189` (10), and `T1059` (8).
Some techniques that CAPEC does publish, such as `T1078` and `T1005`, appear in
CTID labels and in 0 primary paths.

Complete-path techniques are dominated by obfuscation, hijack, and related
post-exploitation IDs (`T1027.009`, `T1027.006`, `T1564.009`, `T1574.006`,
`T1574.007`). Of 107 distinct path techniques on the 66 CVEs, 36 also appear in
the primary CTID union.

## RQ6. Source dependence

CIRCL technique sets match version-aligned CTID unions on 201/201 primary CVEs.
CIRCL is a remapped republication of the same KEV mappings, not an independent
replication.

On the dependence corpora, CIRCL versus the original CTID CSV has exact match
752/812 and mean Jaccard 0.963. CVE2ATT-CK enterprise name mapping versus the
original CTID CSV has exact match 424/769 and mean Jaccard 0.709. CVE2ATT-CK is
CTID-related, frequency-filtered, and historically earlier. It is not an
independent check of locked Task 3.

CIRCL `techniques_derived` is a CVE2CAPEC chain, not a CVE2Graph output. It is
non-empty for 195/201 primary CVEs and overlaps 63/66 reconstructed complete
paths. That overlap reflects shared taxonomy expansion. Unconditional path
overlap with derived labels is 63/201, much higher than path overlap with CTID
(5/201).

## Version alignment

Native exact and version-aligned exact results are identical on the primary
complete-path tables. Alignment changed union labels on 3/66 complete-path CVEs
(`CVE-2023-0386`, `CVE-2023-22952`, `CVE-2025-31201`) and changed overlap status
on 0 CVEs. The conservative replacement rule therefore does not create the
observed agreement pattern.

## Secondary populations

CTID ∩ locked eligible = 59, all inside the primary 201. Snapshot NVD CWE and
locked gold CWE agree on 59/59. The known locked-test mismatch `CVE-2023-41293`
is not in this CTID overlap.

On the 59: complete path 20/59 = 0.339 (0.231–0.466); conditional union overlap
2/20 = 0.100 (0.028–0.301); exploitation overlap 0/20.

On the 14 locked-test CTID CVEs: complete path 5/14; path overlap 2/14
unconditionally and 2/5 conditionally; exploitation overlap 0. Nine of the 14
have no complete path. These are case counts, not a headline metric.

## CWE-source sensitivity

CIRCL CWE strings match snapshot NVD on 176/201 primary CVEs (0.876,
0.823–0.914). Reconstructing paths from CIRCL CWEs yields 57 complete paths
rather than 66, and unconditional union overlap 2/201 rather than 5/201. Nine
CVEs change complete-path status, including two of the five snapshot-CWE
agreements (`CVE-2023-46805`, `CVE-2025-48928`). Snapshot NVD remains the
primary CWE source because it matches graph construction. The sensitivity
result shows that agreement counts are CWE-source dependent.

## Limitations

- CTID KEV is selected, incomplete relative to KEV, and methodology-driven.
- The diagnostic describes exploited-in-the-wild CVEs with CTID mappings. It
  does not describe the 10,083 eligible benchmark CVEs.
- Snapshot CWE labels are noisy weak supervision. Three CTID CVEs have only
  `NVD-CWE-noinfo`.
- CAPEC 3.9 (January 2023) is older than ATT&CK 19.1. Some coverage gaps may
  be catalogue-age gaps.
- Complete-path n = 66 is modest; Wilson intervals are wide.
- Saved rankings do not cover the diagnostic population.
- CIRCL and CVE2ATT-CK are CTID-related.
- Earlier feasibility counts, including 5/66, were inspected before this
  freeze. This run documents the same pattern under the frozen rules; it is
  not an independent confirmation.
- Agreement with CTID is not contextual relevance and not operational
  validation.

## Assessment

The findings materially strengthen the paper as construct-validity evidence.
They show that Task 3 proxy gold and curated CVE-to-ATT&CK interpretations are
different objects: most CTID KEV 2023+ CVEs lack a complete source-published
path, and complete paths rarely contain the curated exploitation technique.

The findings do not strengthen the paper as a new accuracy result. They do not
replace Hits@10 0.303, and they do not establish that either source is
operationally correct.
