"""Fetching the program: each attempt under names of its own, from where its owner says
too, and never one that lies in the current folder."""

import os
import sys

import pytest

import basic_i2p as pkg


def test_two_that_fetch_at_once_do_not_write_under_one_name(tmp_path, monkeypatch):
    # with one name for all, the second one's bytes were unpacked under the first
    # one's checked hash
    used = []

    def download(url, dest, *_a, **_k):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"x")
        used.append(dest)
        raise pkg.requests.ConnectionError("gone")

    monkeypatch.setattr(pkg, "_platform_key", lambda: "win64")
    monkeypatch.setattr(pkg, "_download", download)
    for _ in range(2):
        with pytest.raises(pkg.I2PBinaryNotFound):
            pkg._auto_download_i2pd(tmp_path / "bin" / "it")
    assert used[0].name != used[-1].name
    assert not list(tmp_path.rglob("*.partial"))


def test_its_owner_may_say_where_from(tmp_path, monkeypatch):
    monkeypatch.setenv("BASIC_I2P_FROM", "https://elsewhere.example/a/file")
    asked = []

    def download(url, dest, *_a, **_k):
        asked.append(url)
        raise pkg.requests.ConnectionError("gone")

    monkeypatch.setattr(pkg, "_platform_key", lambda: "win64")
    monkeypatch.setattr(pkg, "_download", download)
    with pytest.raises(pkg.I2PBinaryNotFound, match="BASIC_I2P_FROM"):
        pkg._auto_download_i2pd(tmp_path / "bin" / "it")
    assert asked[0] == "https://elsewhere.example/a/file"
    pkg._check_redirect_origin("https://elsewhere.example/b")
    for other in ("https://other.example/b", "http://elsewhere.example/b"):
        with pytest.raises(pkg.I2PBinaryNotFound):
            pkg._check_redirect_origin(other)


def test_one_in_the_current_folder_is_not_taken(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "it").write_text("")
    monkeypatch.setattr(pkg.shutil, "which", lambda _name: str(tmp_path / "it"))
    assert pkg._on_path("it") is None
    monkeypatch.setattr(pkg.shutil, "which", lambda _name: sys.executable)
    assert pkg._on_path("it") == sys.executable


def test_what_a_killed_one_left_is_swept_after_a_day(tmp_path):
    old, new = tmp_path / "a.partial", tmp_path / "b.partial"
    for path in (old, new):
        path.write_text("")
    os.utime(old, (1, 1))
    pkg._sweep(tmp_path)
    assert not old.exists() and new.exists()
