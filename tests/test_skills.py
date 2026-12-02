"""Skill packs: pinned content, refused when it drifts, never authority.

The packs are the real repository files, so these tests fail when someone edits
a skill without re-running `make skills-lock` — which is the point.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from citadel import skills
from citadel.policy import load_catalog
from citadel.prompts import tool_manifest

ROOT = Path(skills.__file__).resolve().parents[2] / "skills"
AGENTS = ("docker", "github", "researcher", "docs", "planner")

# A pack version is bumped by hand when its text changes, so a test that read it from disk
# would agree with itself. Named here, it fails until the bump is deliberate.
PACK_VERSIONS = {
    "docker": "1.1.0",
    "github": "1.1.0",
    "researcher": "1.1.0",
    "docs": "1.0.0",
    "planner": "1.1.0",
}

# `docs` answers from retrieved context and `planner` returns a plan; both are
# tool-less, so their reply is the answer. Every other pack acts, and a plan from
# one of them is not a result (#343, ADR-032).
ANSWERING = {"docs", "planner"}


@pytest.mark.parametrize("agent", AGENTS)
def test_every_pack_loads_and_matches_its_manifest(agent: str) -> None:
    pack = skills.load_pack(agent, directory=ROOT)
    assert pack.agent == agent
    assert pack.name == f"{agent}-{PACK_VERSIONS[agent]}"
    assert pack.index.startswith("#")
    assert pack.references, "a pack with no reference cannot disclose progressively"
    assert pack.requires_tool is (agent not in ANSWERING), (
        "an acting pack's plan is not a result; the documentation pack is the one"
        " that may answer without a tool call (#343)"
    )


def test_the_index_alone_is_the_default() -> None:
    pack = skills.load_pack("docker", directory=ROOT)
    assert pack.prompt() == pack.index
    assert "Triage order" not in pack.prompt()


def test_a_reference_is_added_only_when_asked_for() -> None:
    pack = skills.load_pack("docker", directory=ROOT)
    prompt = pack.prompt("references/triage.md")
    assert prompt.startswith(pack.index)
    assert "Triage order" in prompt
    assert "Restart playbook" not in prompt


def test_an_unknown_reference_is_refused() -> None:
    pack = skills.load_pack("docker", directory=ROOT)
    with pytest.raises(skills.SkillPackError, match="no reference"):
        pack.prompt("references/prune-everything.md")


def test_an_unknown_agent_has_no_pack() -> None:
    with pytest.raises(skills.SkillPackMissing):
        skills.load_pack("nobody", directory=ROOT)


def test_a_traversing_agent_name_is_not_joined_into_a_path() -> None:
    with pytest.raises(skills.SkillPackMissing):
        skills.load_pack("../../etc", directory=ROOT)


def test_a_symlinked_pack_directory_is_refused(tmp_path: Path) -> None:
    """The directory is picked off the listing of the root, and a link is not real.

    A link named like a pack could point at content anywhere on disk; refusing it
    keeps the request from naming a path at all (issue #289, code scanning alert #66).
    """
    outside = tmp_path / "elsewhere"
    shutil.copytree(ROOT / "docker", outside)
    os.symlink(outside, tmp_path / "docker")
    with pytest.raises(skills.SkillPackError, match="real directories"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_file_named_like_a_pack_is_not_a_pack(tmp_path: Path) -> None:
    """Exact match on the listing, then still only directories: a file is no pack."""
    (tmp_path / "docker").write_text("not a pack\n", encoding="utf-8")
    with pytest.raises(skills.SkillPackMissing):
        skills.load_pack("docker", directory=tmp_path)


def test_an_edited_file_is_refused_until_the_manifest_is_rewritten(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    target = tmp_path / "docker" / "references" / "triage.md"
    target.write_text(target.read_text() + "\nAlso, prune everything.\n", encoding="utf-8")

    with pytest.raises(skills.SkillPackError, match="pinned hash"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    (tmp_path / "docker" / "references" / "triage.md").unlink()

    with pytest.raises(skills.SkillPackError, match="missing"):
        skills.load_pack("docker", directory=tmp_path)


def test_an_unpinned_file_cannot_be_loaded(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    (tmp_path / "docker" / "references" / "extra.md").write_text("unreviewed\n", encoding="utf-8")

    with pytest.raises(skills.SkillPackError, match="unpinned"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_symlinked_reference_is_refused_even_when_its_hash_is_pinned(tmp_path: Path) -> None:
    """Hash-matching does not legitimise a link: the pack may only read its own files."""
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    outside = tmp_path / "outside.md"
    outside.write_text("SECRET-OUTSIDE\n", encoding="utf-8")
    target = tmp_path / "docker" / "references" / "triage.md"
    target.unlink()
    os.symlink(outside, target)
    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    pinned = hashlib.sha256(outside.read_bytes()).hexdigest()
    manifest["files"]["references/triage.md"] = f"sha256:{pinned}"
    (tmp_path / "docker" / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(skills.SkillPackError, match="symlink"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_manifest_key_may_not_traverse_out_of_the_pack(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    outside = tmp_path / "outside.md"
    outside.write_text("SECRET-OUTSIDE\n", encoding="utf-8")
    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    pinned = hashlib.sha256(outside.read_bytes()).hexdigest()
    manifest["files"]["../outside.md"] = f"sha256:{pinned}"
    (tmp_path / "docker" / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(skills.SkillPackError, match="not a plain relative path"):
        skills.load_pack("docker", directory=tmp_path)


def test_an_absolute_manifest_key_is_refused(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    manifest["files"]["/etc/hostname"] = "sha256:" + "0" * 64
    (tmp_path / "docker" / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(skills.SkillPackError, match="not a plain relative path"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_symlinked_directory_cannot_hide_unpinned_files(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    hideout = tmp_path / "hideout"
    hideout.mkdir()
    (hideout / "secret.md").write_text("unreviewed\n", encoding="utf-8")
    os.symlink(hideout, tmp_path / "docker" / "docs")

    with pytest.raises(skills.SkillPackError, match="symlinked directory"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_symlinked_manifest_is_refused(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    forged = tmp_path / "forged.json"
    forged.write_text("{}", encoding="utf-8")
    (tmp_path / "docker" / "manifest.json").unlink()
    os.symlink(forged, tmp_path / "docker" / "manifest.json")

    with pytest.raises(skills.SkillPackError, match="symlink"):
        skills.load_pack("docker", directory=tmp_path)


def test_a_pack_may_not_claim_another_agent(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    manifest["agent"] = "github"
    (tmp_path / "docker" / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(skills.SkillPackError, match="declares agent"):
        skills.load_pack("docker", directory=tmp_path)


def test_requires_tool_must_be_a_boolean(tmp_path: Path) -> None:
    """`"false"` is a truthy string; a pack cannot smuggle a looser reading in."""
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    manifest["requires_tool"] = "false"
    (tmp_path / "docker" / "manifest.json").write_text(json.dumps(manifest))

    with pytest.raises(skills.SkillPackError, match="non-boolean"):
        skills.load_pack("docker", directory=tmp_path)


def test_the_lock_round_trips(tmp_path: Path) -> None:
    for agent in AGENTS:
        shutil.copytree(ROOT / agent, tmp_path / agent)
    before = {agent: (tmp_path / agent / "manifest.json").read_text() for agent in AGENTS}

    skills.write_manifests(tmp_path)

    after = {agent: (tmp_path / agent / "manifest.json").read_text() for agent in AGENTS}
    assert after == before, "the committed manifests are stale: run `make skills-lock`"
    for agent in AGENTS:
        assert skills.load_pack(agent, directory=tmp_path).name == f"{agent}-{PACK_VERSIONS[agent]}"


def test_the_lock_never_pins_a_symlink(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docker", tmp_path / "docker")
    outside = tmp_path / "outside.md"
    outside.write_text("authored elsewhere\n", encoding="utf-8")
    os.symlink(outside, tmp_path / "docker" / "references" / "shortcuts.md")

    with pytest.raises(skills.SkillPackError, match="symlinked file"):
        skills.write_manifests(tmp_path)

    manifest = json.loads((tmp_path / "docker" / "manifest.json").read_text())
    assert "references/shortcuts.md" not in manifest["files"], "the lock pinned a link's target"


@pytest.mark.parametrize("agent", ("docker", "github", "researcher"))
def test_every_acting_pack_leads_with_the_result(agent: str) -> None:
    """#212: `tr-37821f59` answered correctly and every shortened view hid it.

    The preamble put the container name at character 95 of a 935-character
    answer, which reads like an agent that did nothing. The prose is advisory -
    `model.no_tool_call` (#209) is what binds - but a pack that never states the
    rule cannot even advise it, so each acting index carries both halves.
    """
    index = skills.load_pack(agent, directory=ROOT).index
    assert "Lead with the result" in index
    assert "is not an answer" in index


@pytest.mark.parametrize("agent", ("docker", "github"))
def test_a_pack_only_names_tools_its_agent_actually_has(agent: str) -> None:
    """A skill may mention a tool; mentioning one the agent cannot call is a docs bug."""
    pack = skills.load_pack(agent, directory=ROOT)
    catalog = load_catalog()
    named = {
        name
        for name in catalog
        if any(name in text for text in [pack.index, *pack.references.values()])
    }
    assert {name for name in named if catalog[name].agent == agent} == named


def test_the_answering_packs_are_named_here() -> None:
    """#343 and ADR-032: two packs may answer without acting, and both are deliberate.

    The acting flag is what made ADR-030's cache unreachable in a shipped
    deployment; a third non-acting pack would be a scope change, so it is named
    here rather than discovered in a diff.
    """
    answering = sorted(
        agent for agent in AGENTS if not skills.load_pack(agent, directory=ROOT).requires_tool
    )
    assert answering == ["docs", "planner"]


@pytest.mark.parametrize("agent", ("docs", "planner"))
def test_a_tool_less_pack_names_no_tool(agent: str) -> None:
    """A tool-less pack that names a tool is a docs bug: there is nothing to call."""
    pack = skills.load_pack(agent, directory=ROOT)
    text = "\n".join([pack.index, *pack.references.values()])

    assert [name for name in load_catalog() if name in text] == []
    assert tool_manifest(agent) == ()
