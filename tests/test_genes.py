import csv, io, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hexlab.genes import gene_from_row, guess_class

def test_row_with_id_and_type():
    g = gene_from_row({"program":"GitLab","title":"SSRF in import","link":"hackerone.com/reports/12345","upvotes":"7","bounty":"1000.0","vuln_type":"Server-Side Request Forgery (SSRF)"})
    assert g.gene_id == "gene-h1-12345"
    assert g.report_id == 12345
    assert g.class_guess == ""
    assert g.generation == 0

def test_blank_type_gets_guess_not_type():
    g = gene_from_row({"program":"X","title":"Stored XSS in profile","link":"hackerone.com/reports/999","upvotes":"1","bounty":"0","vuln_type":""})
    assert g.vuln_type == ""
    assert "XSS" in g.class_guess

def test_guess_empty_when_no_hint():
    assert guess_class("Something odd happened in the export") == ""
