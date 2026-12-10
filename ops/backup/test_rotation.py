# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Parametrisierte Tests für die Aufbewahrung im nächtlichen Backup (bk.keep_set): nie alles löschen, immer die
neuesten Stände, Wochenstände auch bei Lücken. Aufruf: python3 ops/tools/minitest.py ops/backup/test_rotation.py"""
import datetime as dt
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("BACKUP_ROOT", tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import bk  # noqa: E402
from paramcase import cases  # noqa: E402

END = dt.date(2026, 12, 6)   # ein Sonntag


def days(n, step=1, end=END):
    return [end - dt.timedelta(days=i * step) for i in range(n)]


@cases("keep_daily_series", [(n, d, w) for n in (1, 5, 14, 15, 30, 60, 120) for d in (3, 14) for w in (0, 8)])
def _series(n, daily, weekly):
    ds = days(n)
    keep = bk.keep_set(ds, daily=daily, weekly=weekly)
    assert sorted(ds, reverse=True)[:daily] == sorted(keep, reverse=True)[:min(daily, n)]
    assert keep <= set(ds) and keep
    sundays = [d for d in keep if d.isoweekday() == 7 and d not in sorted(ds, reverse=True)[:daily]]
    assert len(sundays) <= weekly
    assert len(keep) <= daily + weekly


@cases("keep_gaps_never_empty", [(n, step) for n in (1, 2, 3, 10, 40) for step in (1, 2, 3, 7, 10, 30)])
def _gaps(n, step):
    ds = days(n, step)
    keep = bk.keep_set(ds)
    assert keep and max(ds) in keep and keep <= set(ds)


@cases("keep_weekly_reps", [(w, n) for w in (1, 4, 8, 12) for n in (20, 70, 140)])
def _weekly(weekly, n):
    ds = days(n)
    keep = bk.keep_set(ds, daily=1, weekly=weekly)
    # END ist ein Sonntag: neuester Stand = zugleich erster Wochenstand
    assert all(d.isoweekday() == 7 for d in keep), keep
    sundays = sorted((d for d in ds if d.isoweekday() == 7), reverse=True)
    assert sorted(keep, reverse=True) == sundays[:weekly]


@cases("keep_duplicates_and_order", [list(reversed(days(20))), days(20) + days(20), days(20)[::3] + days(20)[1::3]])
def _dups(ds):
    keep = bk.keep_set(ds)
    assert keep == bk.keep_set(sorted(set(ds)))


def test_keep_empty():
    assert bk.keep_set([]) == set()


@cases("keep_week_without_sunday_counts_when_closed", [1, 2, 3, 4, 5, 6])
def _nosunday(weekday):
    # nur ein Stand in einer vergangenen Woche (kein Sonntag) + aktuelle Stände: der alte bleibt als Wochenstand
    old = dt.date(2026, 11, 2) + dt.timedelta(days=weekday - 1)
    ds = days(3) + [old]
    keep = bk.keep_set(ds, daily=3, weekly=8)
    assert old in keep
