#!/usr/bin/env python3
"""
Find Diaphora matches for one function instead of diffing two whole databases.

Usage:
  python targeted_function_match.py main.sqlite diff.sqlite 0x123456
  python targeted_function_match.py main.sqlite diff.sqlite 123456 --limit 20

The address is interpreted in the first database. It may be either the function
start address or an address inside a function. The script finds the containing
function in the first database, attaches the second database as Diaphora's
``diff`` database, and runs Diaphora's Best, Partial and Unreliable SQL
heuristics with the first-side function restricted to that one row. Experimental
heuristics are not run.
"""

import argparse
import re
import sys
import threading
import traceback

import diaphora
import diaphora_config as config
from diaphora_heuristics import (
  HEURISTICS,
  HEUR_FLAG_SAME_CPU,
  HEUR_FLAG_SLOW,
  HEUR_FLAG_UNRELIABLE,
  HEUR_TYPE_NO_FPS,
  HEUR_TYPE_RATIO,
  HEUR_TYPE_RATIO_MAX,
  HEUR_TYPE_RATIO_MAX_TRUSTED,
  get_query_fields,
)


class CTargetedBinDiff(diaphora.CBinDiff):
  """Run Diaphora SQL heuristics with ``functions f`` limited to one row."""

  def __init__(self, db_name, target_func_id):
    super().__init__(db_name)
    self.target_func_id = int(target_func_id)
    self.unreliable = True
    self.experimental = False
    self.verbose = False
    self.skipped_heuristics = []

  def skip_heuristic(self, name, reason):
    self.skipped_heuristics.append((name, reason))
    if self.verbose:
      print(f"Skipping heuristic '{name}': {reason}")

  def restrict_sql(self, sql):
    replacement = (
      "from (select * from functions where id = "
      f"{self.target_func_id}) f"
    )
    new_sql, count = re.subn(
      r"\bfrom\s+(?:main\.)?functions\s+f\b", replacement, sql, count=1,
      flags=re.IGNORECASE,
    )
    if count != 1:
      return None
    return new_sql

  def run_targeted_heuristics_for_category(self, category_name):
    postfix = config.SQL_DEFAULT_POSTFIX if self.ignore_small_functions else ""
    for heur in HEURISTICS:
      if heur["category"] != category_name:
        continue

      name = heur["name"]
      flags = heur["flags"]
      if HEUR_FLAG_UNRELIABLE in flags and not self.unreliable:
        continue
      if HEUR_FLAG_SLOW in flags and not self.slow_heuristics:
        continue
      if HEUR_FLAG_SAME_CPU in flags and not self.is_same_processor:
        continue

      if category_name.lower() == "unreliable":
        best = "partial"
        partial = "unreliable"
      else:
        best = "best"
        partial = "partial"

      sql = self.restrict_sql(heur["sql"].replace("%POSTFIX%", postfix))
      if sql is None:
        self.skip_heuristic(name, "cannot be safely restricted to the target function")
        continue
      ratio = heur["ratio"]
      try:
        if ratio == HEUR_TYPE_NO_FPS:
          self.add_matches_from_query(sql, best)
        elif ratio == HEUR_TYPE_RATIO:
          self.add_matches_from_query_ratio(sql, best, partial)
        elif ratio == HEUR_TYPE_RATIO_MAX:
          self.add_matches_from_query_ratio_max(sql, best, partial, heur["min"])
        elif ratio == HEUR_TYPE_RATIO_MAX_TRUSTED:
          self.add_matches_from_query_ratio_max_trusted(sql, heur["min"])
        else:
          raise ValueError(f"invalid heuristic ratio type for {name}")
      except (KeyboardInterrupt, SystemExit):
        raise
      except Exception as exc:
        self.skip_heuristic(name, str(exc))
        if self.verbose:
          traceback.print_exc()

  def find_targeted_same_name(self):
    desc = "Perfect match, same name"
    sql = (
      "select distinct "
      + get_query_fields(desc)
      + """
         from functions f,
              diff.functions df
        where f.id = ?
          and (df.mangled_function = f.mangled_function
           or df.name = f.name)
          and f.name not like 'nullsub_%'"""
    )

    cur = self.db_cursor()
    try:
      cur.execute(sql, (self.target_func_id,))
      for row in cur.fetchall():
        name = row["mangled1"]
        if self.ignore_sub_names and name.startswith("sub_"):
          continue
        should_add, ratio = self.check_match(row)
        if not should_add:
          continue
        chooser = "best" if ratio == 1.0 else "partial"
        item = [
          str(row["ea"]),
          row["name1"],
          row["ea2"],
          row["name2"],
          row["description"],
          ratio,
          int(row["nodes1"]),
          int(row["nodes2"]),
        ]
        self.add_match(row["name1"], row["name2"], ratio, item, chooser)
    finally:
      cur.close()

  def run_targeted_diff(self, diff_db):
    threading.current_thread().timeout = False
    self.attach_database(diff_db)
    self.last_diff_db = diff_db
    self.is_same_processor = self.same_processor_both_databases()

    cur = self.db_cursor()
    try:
      self.total_functions1 = cur.execute(
        "select count(*) from functions"
      ).fetchone()[0]
      self.total_functions2 = cur.execute(
        "select count(*) from diff.functions"
      ).fetchone()[0]
    finally:
      cur.close()

    self.find_targeted_same_name()
    self.run_targeted_heuristics_for_category("Best")
    self.run_targeted_heuristics_for_category("Partial")
    self.run_targeted_heuristics_for_category("Unreliable")
    self.final_pass()


def parse_address(value):
  try:
    return int(value, 0)
  except ValueError as exc:
    raise argparse.ArgumentTypeError(f"invalid address: {value}") from exc


def find_containing_function(db, ea):
  row = db.execute(
    """
    select id, address, name, size, nodes, instructions
      from functions
     where cast(address as integer) <= ?
       and ? < cast(address as integer) + cast(size as integer)
     order by cast(address as integer) desc
     limit 1
    """,
    (ea, ea),
  ).fetchone()
  if row is not None:
    return row

  return db.execute(
    """
    select id, address, name, size, nodes, instructions
      from functions
     where cast(address as integer) <= ?
     order by cast(address as integer) desc
     limit 1
    """,
    (ea,),
  ).fetchone()


def iter_results(bindiff):
  for category in ("best", "partial", "unreliable"):
    for item in bindiff.all_matches[category]:
      yield {
        "category": category,
        "ea": int(item[0]),
        "name": item[1],
        "ea2": int(item[2]),
        "name2": item[3],
        "description": item[4],
        "ratio": float(item[5]),
        "nodes": int(item[6]),
        "nodes2": int(item[7]),
      }


def main(argv=None):
  parser = argparse.ArgumentParser(
    description="Find likely Diaphora matches for one address from the first database."
  )
  parser.add_argument("main_db", help="Diaphora export SQLite for file 1")
  parser.add_argument("diff_db", help="Diaphora export SQLite for file 2")
  parser.add_argument("address", type=parse_address, help="address in file 1")
  parser.add_argument("--limit", type=int, default=10, help="maximum results to print")
  parser.add_argument(
    "--verbose",
    action="store_true",
    help="print skipped heuristics that cannot be safely restricted",
  )
  args = parser.parse_args(argv)

  bindiff = CTargetedBinDiff(args.main_db, 0)
  bindiff.verbose = args.verbose
  target = find_containing_function(bindiff.db, args.address)
  if target is None:
    print(f"No function found at or before 0x{args.address:x}", file=sys.stderr)
    return 1

  bindiff.target_func_id = int(target["id"])
  print(
    "Target: "
    f"0x{int(target['address']):x} {target['name']} "
    f"(id={target['id']}, size={target['size']}, "
    f"nodes={target['nodes']}, instructions={target['instructions']})"
  )

  bindiff.run_targeted_diff(args.diff_db)
  if bindiff.skipped_heuristics:
    print(f"Skipped heuristics: {len(bindiff.skipped_heuristics)}")
    if args.verbose:
      for name, reason in bindiff.skipped_heuristics:
        print(f"  - {name}: {reason}")

  results = sorted(
    iter_results(bindiff),
    key=lambda item: (
      {"best": 0, "partial": 1, "unreliable": 2}[item["category"]],
      -item["ratio"],
      item["ea2"],
    ),
  )

  if not results:
    print("No best, partial or unreliable matches found.")
    return 2

  for index, item in enumerate(results[: args.limit], 1):
    print(
      f"{index:02d}. {item['category']:10s} "
      f"ratio={item['ratio']:.5f} "
      f"0x{item['ea']:x}:{item['name']} -> "
      f"0x{item['ea2']:x}:{item['name2']} "
      f"nodes={item['nodes']}/{item['nodes2']} "
      f"heuristic={item['description']}"
    )

  return 0


if __name__ == "__main__":
  raise SystemExit(main())
