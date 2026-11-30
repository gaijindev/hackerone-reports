# HexLab A1: historical lineage

Phase A1 of the Genetic Payload Lab (spec section 2.7): lineage edges
between generation 0 Attack Genes, built only from already disclosed
reports. This is the public half of the Lab. It restates relationships
between published reports; it contains no evolved payload, no mutation
output and nothing from the private Lab's runs.

Code: `hexlab/lineage.py`. Run it against an enriched gene store:

```text
python3 -m hexlab.lineage genes.jsonl lineage-edges.jsonl --summary lineage-summary.json
```

Numbers below are from the run of 2026-11-30 against the enriched store
built by the private Lab's coverage pass: 15,219 generation 0 genes,
428 programmes.

## What an edge is, and is not

An edge joins two disclosed reports and carries, in its evidence field,
exactly which fields matched, plus both source report links. An edge is
evidence labelled, not proven descent: reports do not literally descend
from each other, nobody here claims a later reporter read the earlier
report, and a similarity edge says only that the extracted texts match
to the stated degree. Edge direction is ascending HackerOne report id,
which is submission order, used only to orient chains. It is not a
disclosure date.

Six edge kinds:

- `same_programme_weakness` (9,930): same programme, same weakness,
  chained adjacently in report order.
- `same_programme_class` (5,279): same programme, same broad class,
  adjacent pairs not already joined by the weakness chain.
- `mechanism_similarity` (899): extracted mechanism texts in the same
  class share at least 4 tokens with Jaccard similarity at least 0.30.
- `payload_shape_similarity` (491): same rule for payload shapes, at
  least 3 shared tokens.
- `mechanism_and_payload_similarity` (32): both of the above at once.
- `protection_beaten_chain` (611): same programme and class, where the
  later report's protection beaten names a protection the earlier
  report faced, meaning its own protection beaten names it or its
  title, mechanism or payload text mentions it. A mention is text
  evidence of an encounter, not proof the protection stopped anything.

Programme groups are chained adjacently, never drawn as cliques, and
similarity edges are capped at 3 per gene so hub reports cannot
dominate. Total: **17,242 edges**.

## Edges by class

| Class | Edges |
| --- | --- |
| xss | 3,371 |
| generic-other | 3,095 |
| access-control | 2,097 |
| information-disclosure | 2,079 |
| authentication | 1,239 |
| code-execution | 1,022 |
| memory-corruption | 916 |
| resource-exhaustion | 541 |
| business-logic | 528 |
| csrf | 506 |
| http-protocol | 329 |
| path-traversal | 319 |
| sqli | 314 |
| crypto | 296 |
| open-redirect | 286 |
| ssrf | 269 |
| race-condition | 32 |
| file-upload | 3 |

The class label is the Lab's local 18 class mapping over weakness
names (ordered keyword rules, generic fallback), repeated inside
`hexlab/lineage.py` so the module is self contained.

## Data limits, stated plainly

Similarity and protection edges can only exist where the enriched
fields exist. In this store, of 15,219 genes: mechanism is filled for
8,892, payload shape for 3,633, and protection beaten for only 1,300.
2,722 genes have no write-up text on HexBrain at all, so nothing can be
extracted for them from that source. That is why protection chains are
only 611 edges and why they concentrate in XSS, where write-ups name
CSP, filters and sanitizers far more often than other classes name
their protections. file-upload and race-condition are thin because
their enriched fields are thin, not because the reports are unrelated.
As extraction coverage grows, these edges grow; nothing here is
backfilled by guessing.

## Strongest chains

Ranked over protection and similarity edges only (programme adjacency
edges excluded, they would chain whole programme histories together),
selected to be mutually distinct. Full chains with every citation are
in the run's summary JSON; the top chains are reproduced here.

### 1. GitLab stored XSS and CSP, 23 reports, score 65.4

21 protection beaten edges and 1 payload shape edge. A decade of
GitLab XSS reports walking through CSP and sanitizers:

- Persistent XSS on public project page, https://hackerone.com/reports/129736
- Persistent XSS on public wiki pages, https://hackerone.com/reports/136333
- Double linking cause XSS (but blokeced by CSP in gitlab.com), https://hackerone.com/reports/729341
- Stored XSS in markdown when redacting references, https://hackerone.com/reports/836649
- SafeParamsHelper::safe_params is not so safe, https://hackerone.com/reports/946728
- Store-XSS in error message of build-dependencies, https://hackerone.com/reports/950190
- Stored-XSS in merge requests, https://hackerone.com/reports/977697
- Stored XSS in repository file viewer, https://hackerone.com/reports/1072868
- Stored DOM XSS via Mermaid chart, https://hackerone.com/reports/1103258
- XSS by clicking Jira's link, https://hackerone.com/reports/1194254
- Stored XSS in markdown via the DesignReferenceFilter, https://hackerone.com/reports/1212067
- Stored XSS in Mermaid when viewing Markdown files, https://hackerone.com/reports/1212822
- Stored XSS via Mermaid Prototype Pollution vulnerability, https://hackerone.com/reports/1280002
- Stored XSS in merge request creation page through payload in approval rule name, https://hackerone.com/reports/1342009
- Stored XSS on issue comments and other pages which contain notes, https://hackerone.com/reports/1398305
- Stored XSS in Notes (with CSP bypass for gitlab.com), https://hackerone.com/reports/1481207
- XSS in ZenTao integration affecting self hosted instances without strict CSP, https://hackerone.com/reports/1542510
- XSS: `v-safe-html` is not safe enough, https://hackerone.com/reports/1579645
- CSP-bypass XSS in project settings page, https://hackerone.com/reports/1588732
- Stored-XSS with CSP-bypass via labels' color, https://hackerone.com/reports/1665658
- Bypass: Stored-XSS with CSP-bypass via scoped labels' color, https://hackerone.com/reports/1693150
- Stored XSS via Kroki diagram, https://hackerone.com/reports/1731349
- Stored-XSS injected in Wiki page via Banzai pipeline, https://hackerone.com/reports/2257080

### 2. Rails HTML sanitizer bypasses, 15 reports, score 41.71

11 protection beaten edges and 3 payload shape edges, across the Ruby
on Rails and Internet Bug Bounty programmes. The same sanitizer, beaten
in successive configurations, including two reports whose titles state
they are incomplete fixes of an earlier CVE:

- [Rails42] We can inject HTML tags when server is using strip_tags method, https://hackerone.com/reports/81396
- XSS vulnerability in sanitize-method when parsing link's href, https://hackerone.com/reports/328270
- Rails::Html::SafeListSanitizer vulnerable to xss attack in an environment that allows the style, https://hackerone.com/reports/1530898
- Rails::Html::SafeListSanitizer vulnerable to xss attack in an environment that allows the style, https://hackerone.com/reports/1599573
- Incomplete fix for CVE-2022-32209 (XSS in Rails::Html::Sanitizer under certain configurations), https://hackerone.com/reports/1654310
- Rails::Html::SafeListSanitizer vulnerable to XSS when certain tags are allowed (math+style), https://hackerone.com/reports/1656627
- ActionView sanitize helper bypass leading to XSS using SVG tag, https://hackerone.com/reports/1694173
- Rails ActionView sanitize helper bypass leading to XSS using SVG tag, https://hackerone.com/reports/1805873
- CVE-2022-23520: Incomplete fix for CVE-2022-32209 (XSS in Rails::Html::Sanitizer), https://hackerone.com/reports/1805893
- CVE-2022-23519: Rails::Html::SafeListSanitizer vulnerable to XSS when certain tags are allowed, https://hackerone.com/reports/1805899
- [CVE-2024-32464] ActionText ContentAttachment's can Contain Unsanitized HTML, https://hackerone.com/reports/2542806
- ActionView sanitize helper bypass with style, https://hackerone.com/reports/2931639
- ActionView sanitize helper bypass with 'style' and 'svg' tags, https://hackerone.com/reports/2931688
- ActionView sanitize helper bypass with noscript, https://hackerone.com/reports/2931691
- ActionView sanitize helper bypass with math-related tags, https://hackerone.com/reports/2931710

### 3. The other ranked chains, in one line each

- U.S. Dept Of Defense reflected XSS, 17 reports, score 53.25, from
  HTML Injection on a DoD site (https://hackerone.com/reports/198218)
  through repeated Akamai firewall bypass reports to a reflected XSS
  in an SSL VPN endpoint (https://hackerone.com/reports/3238607).
- Node.js third-party modules stored XSS in directory listings, 14
  reports, score 37.76, the same filename injection shape reported
  package after package, from html-janitor
  (https://hackerone.com/reports/308155) to seeftl
  (https://hackerone.com/reports/665302).
- HackerOne's own XSS history, 12 reports, score 33.0, all protection
  chain edges, from "CSP not consistently applied"
  (https://hackerone.com/reports/321) to a reflected XSS via a Wistia
  embed (https://hackerone.com/reports/986386).

## The honesty line

These are disclosed, fixed, historical reports. A chain shows that a
protection or a mechanism recurred across public reports; it does not
show that any programme is vulnerable today, and it is not a testing
lead. The private Lab's mutation work stays private, per the rules in
HEXLAB.md.
