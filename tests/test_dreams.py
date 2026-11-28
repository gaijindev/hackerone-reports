import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hexlab.dreams import dream_from_dict

GOOD = {
    "claim": "A removed member's assistant keeps acting because its token is tied to the workspace, not the membership.",
    "parents": ["gene-h1-1", "gene-h1-2"],
    "why_now": "Targets shipped AI assistants with workspace tokens in 2026.",
    "target_shape": "Workspace app with member removal and an AI assistant integration.",
    "kill_test": "In a clone: remove a member, then call the assistant as them; success for the dream is the call still working.",
    "expected_evidence": "Captured response showing the removed member's assistant completing an action after removal.",
}

def test_good_dream_valid():
    assert dream_from_dict(GOOD).is_valid

def test_dream_without_kill_test_is_discarded():
    bad = dict(GOOD); bad["kill_test"] = ""
    assert not dream_from_dict(bad).is_valid

def test_dream_with_one_parent_is_discarded():
    bad = dict(GOOD); bad["parents"] = ["gene-h1-1"]
    assert not dream_from_dict(bad).is_valid
