// Runs discover along scripted routes (tools/route.ts), one after another, each in a fresh copy of
// the game folder (the game writes its pilot and options there): what each round finds is added to
// entries.txt and recompiled, as in `npm run discover`. Long: minutes per route; run it in the
// background.
//
//   node tools/sweep.ts [--game folder] [--seconds n] route...
//
// A route is route.ts' arguments joined by colons: concourse, proving:0, proving:2:film, timeout,
// tod, exit, historical:1:3, and historical:all (every mission of every category).

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";
import { route } from "./route.ts";

/** missions per historical category, in the room's order (Bonus first) */
export const HISTORICAL = [6, 6, 6, 6, 6];

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { game: { type: "string", default: path.join(root, "../game-xwing/game") }, seconds: { type: "string", default: "1800" } },
});
if (!positionals.length) {
  console.error("usage: node tools/sweep.ts [--game folder] [--seconds n] route... (e.g. historical:all tod proving:0)");
  process.exit(1);
}
const routes = positionals.flatMap((r) =>
  r === "historical:all" ? HISTORICAL.flatMap((n, c) => Array.from({ length: n }, (_, m) => `historical:${c}:${m}`)) : [r]);
const game = path.resolve(values.game!);
if (!existsSync(path.join(game, "BWING.EXE"))) throw new Error(`no BWING.EXE in ${game}`);
console.log(`${routes.length} routes, each in a copy of ${game}`);

const found: string[] = [];
for (const r of routes) {
  const copy = mkdtempSync(path.join(tmpdir(), "xwing-sweep-"));
  try {
    cpSync(game, copy, { recursive: true });
    const keys = route(r.split(":"));
    const res = spawnSync(process.execPath, [path.join(root, "src/cli.ts"), "discover", "--exe", path.join(copy, "BWING.EXE"),
      "--seconds", values.seconds!], {
      cwd: root, encoding: "utf8", maxBuffer: 1 << 28,
      env: { ...process.env, WC_KEYS: keys, WC_MOUSE: "1", WC_TIME: "1000000000" },
    });
    const rounds = (res.stdout ?? "").split("\n").filter((l) => l.startsWith("round"));
    const added = rounds.filter((l) => /adding it|recompiling it/.test(l));
    const last = rounds.at(-1) ?? `discover failed (${res.status})`;
    console.log(`${r}: ${added.length} new, ${last.replace(/^round \d+: /, "")}`);
    for (const l of added) console.log("  " + l);
    found.push(...added);
    if (!/stopped \(exit [03]\)/.test(last)) console.log((res.stdout ?? "").split("\n").slice(-12).join("\n"));
  }
  finally {
    rmSync(copy, { recursive: true, force: true });
  }
}
console.log(`done: ${found.length} entries or drivers added; commit entries.txt (and drivers.txt)`);
