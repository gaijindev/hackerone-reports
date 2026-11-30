"""Historical lineage edges between generation 0 Attack Genes.

Phase A1. Every edge in this module is a statement about two already
disclosed reports: that they share a programme and a weakness or class,
that their extracted mechanism or payload shape texts are similar, or
that they sit in a protection beaten chain. An edge is evidence labelled,
never a claim of proven descent: reports do not literally descend from
each other, and a similarity edge only restates what the evidence dict
says matched.

Public safety line (spec 1.3): this module reads only disclosed report
genes and emits only relationships between them. It contains no mutation
operator, no novel payload and nothing from any private Lab run.

Direction: edges point from the lower HackerOne report id to the higher
one. Report ids are issued in submission order, so this is a report
sequence order, used only to orient chains. It is not a disclosure date
and the summary document says so wherever a chain is shown.
"""
from __future__ import annotations

import collections
import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

# ---------------------------------------------------------------------------
# Broad classes. The enriched gene store was labelled on the server with
# this same ordered keyword mapping (Lab local vocabulary, 18 classes,
# first match wins, generic fallback). It is repeated here so the public
# module is self contained; the mapping assigns a label, it never alters
# a gene.
# ---------------------------------------------------------------------------

CLASS_RULES = [
    ("xss", ["cross-site scripting", "cross site scripting", "basic xss", "dom clobbering"]),
    ("csrf", ["cross-site request forgery", "cross site request forgery"]),
    ("ssrf", ["server-side request forgery", "server side request forgery"]),
    ("sqli", ["sql injection", "sql"]),
    ("code-execution", ["code injection", "command injection", "deserialization",
                        "xml external entities", "remote file inclusion",
                        "resource injection", "template injection", "expression language"]),
    ("path-traversal", ["path traversal", "directory traversal", "file inclusion",
                        "zip slip"]),
    ("file-upload", ["unrestricted upload", "file upload"]),
    ("access-control", ["insecure direct object", "access control", "authorization",
                        "privilege escalation", "forced browsing",
                        "client-side enforcement", "missing function level"]),
    ("authentication", ["authentication", "session fixation", "session expiration",
                        "hard-coded credentials", "hardcoded credentials",
                        "insufficiently protected credentials", "password recovery",
                        "account takeover"]),
    ("open-redirect", ["open redirect", "url redirection", "unvalidated redirect"]),
    ("race-condition", ["race condition", "toctou", "time-of-check"]),
    ("memory-corruption", ["memory corruption", "buffer", "use after free",
                           "out-of-bounds", "out of bounds", "null pointer",
                           "double free", "integer overflow", "integer underflow",
                           "array index", "use of uninitialized", "type confusion"]),
    ("crypto", ["cryptograph", "certificate validation", "man-in-the-middle",
                "man in the middle", "weak encryption", "insufficient entropy"]),
    ("information-disclosure", ["information disclosure", "information exposure",
                                "cleartext", "insecure storage", "sensitive information",
                                "sensitive data", "privacy violation", "debug information",
                                "directory listing", "plaintext storage"]),
    ("resource-exhaustion", ["resource consumption", "denial of service",
                             "allocation of resources", "uncontrolled resource",
                             "improper limitation"]),
    ("http-protocol", ["request smuggling", "response splitting", "crlf",
                       "header injection", "clickjacking", "ui redressing",
                       "cache poisoning", "cache deception"]),
    ("business-logic", ["business logic", "price manipulation", "workflow bypass",
                        "improper input validation", "assumed-immutable",
                        "insufficient logging", "phishing", "spam"]),
]
FALLBACK_CLASS = "generic-other"
CLASS_IDS = [c for c, _ in CLASS_RULES] + [FALLBACK_CLASS]


def class_of(gene: dict) -> str:
    """Broad class label for a gene dict (vuln_type, else class_guess)."""
    name = (gene.get("vuln_type") or gene.get("class_guess") or "").lower()
    if not name:
        return FALLBACK_CLASS
    for class_id, needles in CLASS_RULES:
        for n in needles:
            if n in name:
                return class_id
    return FALLBACK_CLASS


def effective_field(gene: dict, name: str) -> tuple[str, str]:
    """A gene field's usable value and where it came from.

    The enriched store keeps deterministic fills at top level and model
    fills under model_fields[name].value. Returns (value, origin) where
    origin is "gene", "model_fields" or "" when the field is empty.
    """
    value = (gene.get(name) or "").strip()
    if value:
        return value, "gene"
    mf = (gene.get("model_fields") or {}).get(name) or {}
    value = (mf.get("value") or "").strip()
    if value:
        return value, "model_fields"
    return "", ""


def report_link(gene: dict) -> str:
    link = (gene.get("link") or "").strip()
    if not link:
        return ""
    if link.startswith("http://") or link.startswith("https://"):
        return link
    return "https://" + link


# ---------------------------------------------------------------------------
# Edges
# ---------------------------------------------------------------------------

KIND_SAME_PROGRAMME_WEAKNESS = "same_programme_weakness"
KIND_SAME_PROGRAMME_CLASS = "same_programme_class"
KIND_MECHANISM_SIMILARITY = "mechanism_similarity"
KIND_PAYLOAD_SIMILARITY = "payload_shape_similarity"
KIND_MECHANISM_AND_PAYLOAD = "mechanism_and_payload_similarity"
KIND_PROTECTION_CHAIN = "protection_beaten_chain"

EDGE_KINDS = [
    KIND_SAME_PROGRAMME_WEAKNESS,
    KIND_SAME_PROGRAMME_CLASS,
    KIND_MECHANISM_SIMILARITY,
    KIND_PAYLOAD_SIMILARITY,
    KIND_MECHANISM_AND_PAYLOAD,
    KIND_PROTECTION_CHAIN,
]

# Chain scoring weights, used only to rank chains for the summary.
KIND_WEIGHT = {
    KIND_SAME_PROGRAMME_WEAKNESS: 1.25,
    KIND_SAME_PROGRAMME_CLASS: 0.75,
    KIND_MECHANISM_SIMILARITY: 2.0,
    KIND_PAYLOAD_SIMILARITY: 2.0,
    KIND_MECHANISM_AND_PAYLOAD: 2.75,
    KIND_PROTECTION_CHAIN: 3.0,
}


@dataclass
class Edge:
    source_gene_id: str
    target_gene_id: str
    kind: str
    class_id: str
    program: str
    score: float
    evidence: dict
    source_link: str
    target_link: str

    def to_dict(self):
        return asdict(self)


def make_edge(source: dict, target: dict, kind: str, score: float,
              evidence: dict) -> Edge:
    """Build one edge, enforcing the evidence rule.

    Refuses: non generation 0 genes, the same gene twice, report order
    that is not ascending, a missing source report link on either side,
    and empty evidence. An edge that cannot show what matched is not an
    edge.
    """
    if source.get("generation") != 0 or target.get("generation") != 0:
        raise ValueError("lineage edges join generation 0 genes only")
    if source.get("gene_id") == target.get("gene_id"):
        raise ValueError("an edge cannot join a gene to itself")
    s_id, t_id = source.get("report_id"), target.get("report_id")
    if s_id is None or t_id is None or not s_id < t_id:
        raise ValueError("edges need ascending report ids")
    s_link, t_link = report_link(source), report_link(target)
    if not s_link or not t_link:
        raise ValueError("every edge carries both source report links")
    if not evidence:
        raise ValueError("every edge carries its evidence")
    return Edge(
        source_gene_id=source["gene_id"],
        target_gene_id=target["gene_id"],
        kind=kind,
        class_id=class_of(target),
        program=(target.get("program") or "").strip(),
        score=round(float(score), 4),
        evidence=evidence,
        source_link=s_link,
        target_link=t_link,
    )


def validate_edge(edge: Edge) -> bool:
    """The evidence rule, checkable on a built edge."""
    if edge.kind not in EDGE_KINDS:
        raise ValueError(f"unknown edge kind {edge.kind}")
    if not edge.evidence:
        raise ValueError("edge has no evidence")
    if not edge.source_link or not edge.target_link:
        raise ValueError("edge is missing a source report link")
    if edge.source_gene_id == edge.target_gene_id:
        raise ValueError("edge joins a gene to itself")
    return True


def _order_key(gene: dict):
    rid = gene.get("report_id")
    return (rid is None, rid if rid is not None else 0, gene.get("gene_id") or "")


def _ordered_genes(genes: list[dict]) -> list[dict]:
    """Generation 0 genes with a report id and a link, in report order."""
    out = [g for g in genes
           if g.get("generation") == 0 and g.get("report_id") is not None
           and report_link(g)]
    out.sort(key=_order_key)
    return out


def _norm(text: str) -> str:
    return " ".join((text or "").lower().split())


# ---------------------------------------------------------------------------
# Programme chains: same programme plus shared weakness, or shared class.
# Groups are chained adjacently in report order, never drawn as cliques,
# so a programme with hundreds of reports yields a readable chain.
# ---------------------------------------------------------------------------

def _programme_edges(genes: list[dict]) -> tuple[list[Edge], set]:
    edges: list[Edge] = []
    exact_pairs: set = set()

    exact_groups: dict = collections.defaultdict(list)
    for g in genes:
        label = (g.get("vuln_type") or g.get("class_guess") or "").strip()
        if label:
            key = (_norm(g.get("program") or ""), _norm(label))
            exact_groups[key].append((g, "vuln_type" if g.get("vuln_type") else "class_guess", label))
    for members in exact_groups.values():
        members.sort(key=lambda m: _order_key(m[0]))
        for (a, field_name, label), (b, _, _) in zip(members, members[1:]):
            ev = {
                "program": (a.get("program") or "").strip(),
                "matched_field": field_name,
                "matched_value": label,
                "ordering": "report_id_ascending",
            }
            edges.append(make_edge(a, b, KIND_SAME_PROGRAMME_WEAKNESS,
                                   KIND_WEIGHT[KIND_SAME_PROGRAMME_WEAKNESS], ev))
            exact_pairs.add((a["gene_id"], b["gene_id"]))

    class_groups: dict = collections.defaultdict(list)
    for g in genes:
        key = (_norm(g.get("program") or ""), class_of(g))
        class_groups[key].append(g)
    for (program_key, class_id), members in class_groups.items():
        members.sort(key=_order_key)
        for a, b in zip(members, members[1:]):
            if (a["gene_id"], b["gene_id"]) in exact_pairs:
                continue
            ev = {
                "program": (a.get("program") or "").strip(),
                "matched_field": "class",
                "matched_value": class_id,
                "ordering": "report_id_ascending",
            }
            edges.append(make_edge(a, b, KIND_SAME_PROGRAMME_CLASS,
                                   KIND_WEIGHT[KIND_SAME_PROGRAMME_CLASS], ev))
    return edges, exact_pairs


# ---------------------------------------------------------------------------
# Text similarity: mechanism and payload shape.
# Tokens are compared as sets (Jaccard). Candidate pairs come from an
# inverted index over each document's rarest tokens, inside one broad
# class, so the comparison stays bounded on a 15k gene store. A per gene
# degree cap keeps hub documents from dominating the edge list.
# ---------------------------------------------------------------------------

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when",
    "then", "than", "are", "was", "were", "has", "have", "had", "not",
    "but", "can", "all", "any", "via", "using", "used", "use", "user",
    "users", "attacker", "victim", "allows", "allow", "allowed", "which",
    "because", "without", "within", "through", "application", "request",
    "response", "value", "values", "one", "two", "also", "such", "being",
    "been", "does", "did", "will", "would", "could", "should", "their",
    "they", "them", "its", "it", "in", "on", "of", "to", "a", "an", "is",
    "or", "at", "by", "be", "as", "if", "so", "no",
}
TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*")

MECHANISM_THRESHOLD = 0.30
MECHANISM_MIN_SHARED = 4
PAYLOAD_THRESHOLD = 0.30
PAYLOAD_MIN_SHARED = 3
MAX_TOKEN_DF = 60
INDEX_TOKENS_PER_DOC = 18


def tokenize(text: str) -> set:
    out = set()
    for tok in TOKEN_RE.findall((text or "").lower()):
        if len(tok) < 3 or tok in STOPWORDS or tok.isdigit():
            continue
        out.add(tok)
    return out


def _candidate_pairs(docs: list[tuple[int, set]]) -> dict:
    """Map (i, j) index pairs to their shared indexed token count."""
    df: collections.Counter = collections.Counter()
    for _, toks in docs:
        df.update(toks)
    index: dict = collections.defaultdict(list)
    for pos, (gene_pos, toks) in enumerate(docs):
        salient = sorted(toks, key=lambda t: (df[t], t))[:INDEX_TOKENS_PER_DOC]
        for tok in salient:
            if 2 <= df[tok] <= MAX_TOKEN_DF:
                index[tok].append(pos)
    pair_shared: collections.Counter = collections.Counter()
    for positions in index.values():
        for x in range(len(positions)):
            for y in range(x + 1, len(positions)):
                pair_shared[(positions[x], positions[y])] += 1
    return pair_shared


def _similarity_edges(genes: list[dict], max_degree: int = 3) -> list[Edge]:
    by_class: dict = collections.defaultdict(list)
    for g in genes:
        by_class[class_of(g)].append(g)

    # pair key: (source gene_id, target gene_id) -> evidence parts
    found: dict = {}
    for class_id, members in by_class.items():
        members.sort(key=_order_key)
        mech_docs, pay_docs = [], []
        for pos, g in enumerate(members):
            mech, _ = effective_field(g, "mechanism")
            pay, _ = effective_field(g, "payload_shape")
            if mech:
                mech_docs.append((pos, tokenize(mech)))
            if pay:
                pay_docs.append((pos, tokenize(pay)))
        mech_tokens = dict(mech_docs)
        pay_tokens = dict(pay_docs)

        for docs, tokens_by_pos, threshold, min_shared, part in (
            (mech_docs, mech_tokens, MECHANISM_THRESHOLD, MECHANISM_MIN_SHARED, "mechanism"),
            (pay_docs, pay_tokens, PAYLOAD_THRESHOLD, PAYLOAD_MIN_SHARED, "payload"),
        ):
            if len(docs) < 2:
                continue
            doc_pos = [p for p, _ in docs]
            pair_shared = _candidate_pairs(docs)
            for (x, y), shared_indexed in pair_shared.items():
                if shared_indexed < min_shared:
                    continue
                a, b = members[doc_pos[x]], members[doc_pos[y]]
                ta, tb = tokens_by_pos[doc_pos[x]], tokens_by_pos[doc_pos[y]]
                shared = ta & tb
                if len(shared) < min_shared:
                    continue
                sim = len(shared) / len(ta | tb)
                if sim < threshold:
                    continue
                key = (a["gene_id"], b["gene_id"])
                slot = found.setdefault(key, {"a": a, "b": b})
                slot[part] = {
                    "similarity": round(sim, 4),
                    "shared_tokens": sorted(shared)[:12],
                    "shared_token_count": len(shared),
                }

    ranked = []
    for (s_id, t_id), slot in found.items():
        mech, pay = slot.get("mechanism"), slot.get("payload")
        if mech and pay:
            kind = KIND_MECHANISM_AND_PAYLOAD
            score = KIND_WEIGHT[kind] + mech["similarity"] + pay["similarity"]
        elif mech:
            kind = KIND_MECHANISM_SIMILARITY
            score = KIND_WEIGHT[kind] + mech["similarity"]
        else:
            kind = KIND_PAYLOAD_SIMILARITY
            score = KIND_WEIGHT[kind] + pay["similarity"]
        ranked.append((score, s_id, t_id, kind, slot))
    ranked.sort(key=lambda r: (-r[0], r[1], r[2]))

    degree: collections.Counter = collections.Counter()
    edges: list[Edge] = []
    for score, s_id, t_id, kind, slot in ranked:
        if degree[s_id] >= max_degree or degree[t_id] >= max_degree:
            continue
        a, b = slot["a"], slot["b"]
        ev = {
            "matched_field": "class",
            "matched_value": class_of(a),
            "ordering": "report_id_ascending",
        }
        if slot.get("mechanism"):
            ev["mechanism"] = slot["mechanism"]
        if slot.get("payload"):
            ev["payload_shape"] = slot["payload"]
        edges.append(make_edge(a, b, kind, score, ev))
        degree[s_id] += 1
        degree[t_id] += 1
    return edges


# ---------------------------------------------------------------------------
# Protection beaten chains. An earlier gene "faced" a protection when its
# own protection_beaten names it, or when its title, mechanism or payload
# text names it (a mention is text evidence of an encounter, not proof
# the protection stopped anything). A later gene in the same programme
# and class whose protection_beaten names the same protection continues
# the chain. Adjacent pairs only, in report order.
# ---------------------------------------------------------------------------

PROTECTION_SYNONYMS = {
    "csp": ["csp", "content security policy"],
    "2fa": ["2fa", "two-factor", "two factor", "multi-factor", "multifactor"],
    "sso": ["sso", "single sign-on", "single sign on"],
    "waf": ["waf", "web application firewall"],
    "csrf token": ["csrf token", "anti-csrf", "xsrf token", "csrf protection"],
    "captcha": ["captcha", "recaptcha"],
    "allowlist": ["allowlist", "allow list", "whitelist"],
    "rate limit": ["rate limit", "rate-limit", "rate limiting", "throttl"],
    "filter": ["filter", "filtering"],
    "sanitizer": ["sanitiz", "sanitis"],
}


def _protection_key(value: str) -> str:
    return _norm(value)


def _mentions_protection(gene: dict, key: str) -> tuple[bool, list]:
    fields = []
    title = (gene.get("title") or "").lower()
    mech, _ = effective_field(gene, "mechanism")
    pay, _ = effective_field(gene, "payload_shape")
    texts = (("title", title), ("mechanism", mech.lower()), ("payload_shape", pay.lower()))
    for field_name, text in texts:
        for needle in PROTECTION_SYNONYMS.get(key, [key]):
            if needle in text:
                fields.append(field_name)
                break
    return bool(fields), fields


def _protection_edges(genes: list[dict]) -> list[Edge]:
    groups: dict = collections.defaultdict(list)
    for g in genes:
        prot, _ = effective_field(g, "protection_beaten")
        prot_key = _protection_key(prot) if prot else ""
        keys = set(PROTECTION_SYNONYMS)
        if prot_key:
            keys.add(prot_key)
        for key in keys:
            explicit = bool(prot_key) and prot_key == key
            mentioned, mention_fields = (False, [])
            if not explicit:
                mentioned, mention_fields = _mentions_protection(g, key)
            if explicit or mentioned:
                groups[(_norm(g.get("program") or ""), class_of(g), key)].append(
                    (g, explicit, mention_fields))
    edges: list[Edge] = []
    seen: set = set()
    for (program_key, class_id, key), members in groups.items():
        members.sort(key=lambda m: _order_key(m[0]))
        for (a, a_explicit, a_fields), (b, b_explicit, _) in zip(members, members[1:]):
            if not b_explicit:
                continue
            pair = (a["gene_id"], b["gene_id"])
            if pair in seen:
                continue
            seen.add(pair)
            ev = {
                "program": (a.get("program") or "").strip(),
                "matched_field": "class",
                "matched_value": class_id,
                "protection": key,
                "earlier_evidence": "protection_beaten" if a_explicit else "text_mention",
                "ordering": "report_id_ascending",
            }
            if not a_explicit:
                ev["earlier_mention_fields"] = a_fields
            ev["later_evidence"] = "protection_beaten"
            edges.append(make_edge(a, b, KIND_PROTECTION_CHAIN,
                                   KIND_WEIGHT[KIND_PROTECTION_CHAIN], ev))
    return edges


# ---------------------------------------------------------------------------
# Assembly and summary
# ---------------------------------------------------------------------------

def build_edges(genes: list[dict], max_similarity_degree: int = 3) -> list[Edge]:
    ordered = _ordered_genes(genes)
    edges, _ = _programme_edges(ordered)
    edges += _similarity_edges(ordered, max_degree=max_similarity_degree)
    edges += _protection_edges(ordered)
    for e in edges:
        validate_edge(e)
    edges.sort(key=lambda e: (e.kind, e.source_gene_id, e.target_gene_id))
    return edges


STRONG_CHAIN_KINDS = {
    KIND_PROTECTION_CHAIN,
    KIND_MECHANISM_SIMILARITY,
    KIND_PAYLOAD_SIMILARITY,
    KIND_MECHANISM_AND_PAYLOAD,
}


def strongest_chains(edges: list[Edge], genes: list[dict],
                     top: int = 5, min_nodes: int = 4,
                     kinds: set | None = None) -> list[dict]:
    """Longest, heaviest directed paths through the edge graph.

    Edges all point from lower to higher report ids, so the graph is a
    DAG and a simple dynamic program over report order finds the best
    path ending at each gene. Selection is greedy and diverse: a path
    that shares more than half its genes with an already chosen chain
    is skipped, so the summary shows distinct chains, not every nested
    subpath of one long chain. Programme adjacency edges are excluded
    by default (see STRONG_CHAIN_KINDS): on their own they would chain
    a whole programme history together, which says nothing.
    """
    if kinds is None:
        kinds = STRONG_CHAIN_KINDS
    edges = [e for e in edges if e.kind in kinds]
    by_id = {g["gene_id"]: g for g in genes}
    incoming: dict = collections.defaultdict(list)
    for e in edges:
        incoming[e.target_gene_id].append(e)
    order = sorted(by_id, key=lambda gid: _order_key(by_id[gid]))
    best: dict = {}  # gene_id -> (score, node_count, [gene_ids], [kinds])
    for gid in order:
        chosen = (0.0, 1, [gid], [])
        for e in incoming.get(gid, []):
            prev = best.get(e.source_gene_id)
            if prev is None:
                continue
            cand = (prev[0] + e.score, prev[1] + 1,
                    prev[2] + [gid], prev[3] + [e.kind])
            if (cand[0], cand[1]) > (chosen[0], chosen[1]):
                chosen = cand
        best[gid] = chosen
    paths = [v for v in best.values() if v[1] >= min_nodes]
    paths.sort(key=lambda v: (-v[0], -v[1], v[2]))
    out = []
    picked_gene_sets: list[set] = []
    for score, count, gids, kinds in paths:
        gene_set = set(gids)
        if any(len(gene_set & picked) > 0.5 * min(len(gene_set), len(picked))
               for picked in picked_gene_sets):
            continue
        picked_gene_sets.append(gene_set)
        out.append({
            "score": round(score, 2),
            "gene_count": count,
            "edge_kinds": dict(collections.Counter(kinds)),
            "reports": [
                {
                    "gene_id": gid,
                    "title": (by_id[gid].get("title") or "").strip(),
                    "program": (by_id[gid].get("program") or "").strip(),
                    "link": report_link(by_id[gid]),
                }
                for gid in gids
            ],
        })
        if len(out) >= top:
            break
    return out


def summarize(genes: list[dict], edges: list[Edge]) -> dict:
    ordered = _ordered_genes(genes)
    coverage = {}
    for name in ("mechanism", "payload_shape", "protection_beaten"):
        coverage[name] = sum(1 for g in ordered if effective_field(g, name)[0])
    summary = {
        "genes_total": len(genes),
        "genes_generation_0_with_report_id_and_link": len(ordered),
        "field_coverage": coverage,
        "edges_total": len(edges),
        "edges_by_kind": dict(collections.Counter(e.kind for e in edges)),
        "edges_by_class": dict(collections.Counter(e.class_id for e in edges)),
        "edges_by_kind_and_class": {
            kind: dict(collections.Counter(
                e.class_id for e in edges if e.kind == kind))
            for kind in EDGE_KINDS
        },
        "strongest_chains": strongest_chains(edges, ordered),
        "method_notes": [
            "Edges join generation 0 genes only.",
            "Every edge carries the fields that matched and both source report links.",
            "Similarity edges are evidence labelled, not proven descent.",
            "Edge direction is ascending HackerOne report id (submission order), not a disclosure date.",
            "Strongest chains are ranked over protection and similarity edges only, with programme adjacency edges excluded, and are selected to be mutually distinct.",
        ],
    }
    return summary


def load_genes(path: Path) -> list[dict]:
    genes = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                genes.append(json.loads(line))
    return genes


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(
        description="Build historical lineage edges from enriched genes.jsonl")
    ap.add_argument("genes_path")
    ap.add_argument("out_path")
    ap.add_argument("--summary", default="",
                    help="optional path for the summary JSON")
    args = ap.parse_args()

    genes = load_genes(Path(args.genes_path))
    edges = build_edges(genes)
    with open(args.out_path, "w", encoding="utf-8") as f:
        for e in edges:
            f.write(json.dumps(e.to_dict(), ensure_ascii=False) + "\n")
    if args.summary:
        summary = summarize(genes, edges)
        with open(args.summary, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=1)
        print(f"edges: {summary['edges_total']}")
        for kind, count in sorted(summary["edges_by_kind"].items()):
            print(f"  {kind}: {count}")


if __name__ == "__main__":
    main()
