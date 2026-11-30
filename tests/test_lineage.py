import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from hexlab.lineage import (
    KIND_MECHANISM_AND_PAYLOAD, KIND_PROTECTION_CHAIN,
    KIND_SAME_PROGRAMME_CLASS, KIND_SAME_PROGRAMME_WEAKNESS,
    build_edges, class_of, effective_field, make_edge, validate_edge,
)


def gene(report_id, program="GitLab", vuln="SQL Injection", title="t",
         mechanism="", payload="", protection="", model_fields=None):
    g = {
        "gene_id": f"gene-h1-{report_id}",
        "report_id": report_id,
        "program": program,
        "title": title,
        "link": f"hackerone.com/reports/{report_id}",
        "upvotes": 0,
        "bounty": 0.0,
        "vuln_type": vuln,
        "class_guess": "",
        "generation": 0,
        "mechanism": mechanism,
        "payload_shape": payload,
        "protection_beaten": protection,
        "feature_shape": "",
        "outcome": "valid",
        "sources": ["data.csv"],
    }
    if model_fields:
        g["model_fields"] = model_fields
    return g


def kinds_for(edges, a, b):
    return {e.kind for e in edges
            if e.source_gene_id == f"gene-h1-{a}" and e.target_gene_id == f"gene-h1-{b}"}


def test_effective_field_prefers_top_level_then_model():
    g = gene(1, model_fields={"mechanism": {"value": "model text"}})
    assert effective_field(g, "mechanism") == ("model text", "model_fields")
    g["mechanism"] = "top text"
    assert effective_field(g, "mechanism") == ("top text", "gene")
    assert effective_field(g, "payload_shape") == ("", "")


def test_class_mapping_covers_fallback():
    assert class_of(gene(1)) == "sqli"
    assert class_of(gene(1, vuln="Something Unlisted")) == "generic-other"


def test_same_programme_weakness_chain_is_adjacent_with_evidence():
    genes = [gene(30), gene(10), gene(20)]  # unordered on purpose
    edges = build_edges(genes)
    assert kinds_for(edges, 10, 20) >= {KIND_SAME_PROGRAMME_WEAKNESS}
    assert kinds_for(edges, 20, 30) >= {KIND_SAME_PROGRAMME_WEAKNESS}
    # Adjacent chaining only: no clique edge skipping the middle gene.
    assert KIND_SAME_PROGRAMME_WEAKNESS not in kinds_for(edges, 10, 30)
    e = next(e for e in edges if e.kind == KIND_SAME_PROGRAMME_WEAKNESS)
    assert e.evidence["matched_value"] == "SQL Injection"
    assert e.source_link == "https://hackerone.com/reports/10"
    assert e.target_link.startswith("https://hackerone.com/reports/")
    assert validate_edge(e)


def test_same_programme_class_edge_when_weakness_differs():
    genes = [gene(10, vuln="SQL Injection"), gene(20, vuln="SQL Injection".replace("Injection", "Injection "))]
    genes[1]["vuln_type"] = "Blind SQL Injection"
    edges = build_edges(genes)
    assert KIND_SAME_PROGRAMME_CLASS in kinds_for(edges, 10, 20)


def test_mechanism_and_payload_similarity_edge():
    mech_a = "token parser accepted duplicate header value bypass route"
    mech_b = "token parser accepted duplicate header value bypass filter"
    genes = [
        gene(10, mechanism=mech_a, payload="../admin/config token alpha shared"),
        gene(20, mechanism=mech_b, payload="../admin/config token beta shared"),
    ]
    edges = build_edges(genes)
    assert KIND_MECHANISM_AND_PAYLOAD in kinds_for(edges, 10, 20)
    e = next(e for e in edges if e.kind == KIND_MECHANISM_AND_PAYLOAD)
    assert e.evidence["mechanism"]["shared_token_count"] >= 4
    assert e.evidence["payload_shape"]["shared_token_count"] >= 3
    assert validate_edge(e)


def test_dissimilar_texts_get_no_similarity_edge():
    genes = [
        gene(10, mechanism="apple banana cherry delta", payload="one two three"),
        gene(20, mechanism="violet walnut xenon yellow", payload="four five six"),
    ]
    edges = build_edges(genes)
    sim = {KIND_MECHANISM_AND_PAYLOAD, "mechanism_similarity", "payload_shape_similarity"}
    assert not (kinds_for(edges, 10, 20) & sim)


def test_protection_chain_from_text_mention_to_beaten():
    genes = [
        gene(10, title="Login filter evasion notes", vuln="SQL Injection"),
        gene(20, title="Another login issue", vuln="SQL Injection", protection="filter"),
    ]
    edges = build_edges(genes)
    assert KIND_PROTECTION_CHAIN in kinds_for(edges, 10, 20)
    e = next(e for e in edges if e.kind == KIND_PROTECTION_CHAIN)
    assert e.evidence["protection"] == "filter"
    assert e.evidence["earlier_evidence"] == "text_mention"
    assert "title" in e.evidence["earlier_mention_fields"]
    assert e.evidence["later_evidence"] == "protection_beaten"


def test_protection_chain_needs_later_beaten():
    genes = [
        gene(10, title="Login filter evasion notes"),
        gene(20, title="More filter talk"),
    ]
    edges = build_edges(genes)
    assert KIND_PROTECTION_CHAIN not in kinds_for(edges, 10, 20)


def test_generation_1_genes_are_excluded():
    a, b = gene(10), gene(20)
    b["generation"] = 1
    edges = build_edges([a, b])
    assert edges == []


def test_evidence_rule_refuses_missing_link_and_empty_evidence():
    a, b = gene(10), gene(20)
    b["link"] = ""
    with pytest.raises(ValueError):
        make_edge(a, b, KIND_SAME_PROGRAMME_WEAKNESS, 1.0, {"matched_value": "x"})
    a["link"] = "hackerone.com/reports/10"
    b["link"] = "hackerone.com/reports/20"
    with pytest.raises(ValueError):
        make_edge(a, b, KIND_SAME_PROGRAMME_WEAKNESS, 1.0, {})


def test_every_built_edge_carries_evidence_and_links():
    genes = [
        gene(10, protection="WAF"),
        gene(20, protection="WAF"),
        gene(30, vuln="Cross-site Scripting (XSS) - Generic"),
    ]
    for e in build_edges(genes):
        assert validate_edge(e)
        assert e.evidence
        assert e.source_link and e.target_link


def test_strongest_chains_are_distinct_and_cited():
    from hexlab.lineage import strongest_chains
    genes = [gene(i * 10, protection="WAF") for i in range(1, 7)]
    edges = build_edges(genes)
    chains = strongest_chains(edges, genes, top=3, min_nodes=4)
    assert chains
    first = chains[0]
    assert first["gene_count"] >= 4
    assert all(r["link"].startswith("https://hackerone.com/reports/")
               for r in first["reports"])
    if len(chains) > 1:
        a = {r["gene_id"] for r in chains[0]["reports"]}
        b = {r["gene_id"] for r in chains[1]["reports"]}
        assert len(a & b) <= 0.5 * min(len(a), len(b))
