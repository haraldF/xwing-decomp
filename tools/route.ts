// Scripted routes through X-Wing for headless runs and discover: prints a WC_KEYS value (ending in a
// quit) for the instruction clock (WC_TIME fixed, WC_MOUSE=1). Ticks are the game's 291 Hz timer.
//
//   node tools/route.ts concourse
//   node tools/route.ts proving [ship 0-3] [film]   a Proving Ground round: keys, fire, abort (H), the
//                                                    flight recorder (film) or not, the debriefing
//   node tools/route.ts timeout                      a Proving Ground round until its clock runs out
//   node tools/route.ts tod                          Tour of Duty mission 1: briefing, pilot assignment,
//                                                    combat, in-flight options, eject, debriefing
//   node tools/route.ts exit                         a mission ended with "Exit to DOS"
//   node tools/route.ts historical <category> <mission>   (both from 0) the same in historical combat
//
// Every route starts like a first start: the joystick calibration (the headless stick is always
// there), a new pilot ROUTER typed in registration (or ROUTER again, if the folder has it), its door.
// The game writes its pilot and options into the folder: use a copy (tools/sweep.ts makes one).

class Route {
  keys: string[] = [];
  t: number;
  constructor(t: number) { this.t = t; }
  at(t: number): this { this.t = t; return this; }
  wait(n: number): this { this.t += n; return this; }
  raw(s: string): this { this.keys.push(`${this.t}:${s}`); return this; }
  /** a key held for a moment (menus sample keys; a tap is often missed) */
  key(k: string, hold = 30, gap = 300): this {
    this.keys.push(`${this.t}:+${k}`, `${this.t + hold}:-${k}`);
    return this.wait(gap);
  }
  alt(k: string, gap = 300): this {
    this.keys.push(`${this.t}:+alt`, `${this.t + 20}:+${k}`, `${this.t + 50}:-${k}`, `${this.t + 70}:-alt`);
    return this.wait(gap);
  }
  click(x: number, y: number, gap = 1200): this {
    this.keys.push(`${this.t}:@${x}.${y}`, `${this.t + 150}:+lmb`, `${this.t + 180}:-lmb`);
    return this.wait(gap);
  }
  stick(x: number, y: number): this { return this.raw(`%${x}.${y}`); }
  /** the joystick button: fire in flight, "press button" in the calibration */
  button(gap = 300): this {
    this.keys.push(`${this.t}:+j1`, `${this.t + 80}:-j1`);
    return this.wait(gap);
  }
  quit(): string { return [...this.keys, `${this.t}:quit`].join(","); }
}

/** a small deterministic random generator, so a route is the same every time */
function random(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13; s >>>= 0; s ^= s >> 17; s ^= s << 5; s >>>= 0;
    return s / 4294967296;
  };
}

/** from the start to the concourse, ~146000 */
function concourse(): Route {
  const r = new Route(132000);
  r.button(1000).stick(-100, -100).wait(500).button(1000).stick(100, 100).wait(500).button(1000).stick(0, 0).wait(500).button(0);
  r.at(141000);
  for (const c of "router") r.key(c, 20, 100);
  r.at(142000).key("enter");
  return r.at(143000).click(15, 60).at(146000);
}

/** combat flight for n ticks: stick moves with fire, now and then a cockpit key */
function fight(r: Route, n: number, seed: number, keys = "t t r w f x 1 2 3 t".split(" ")): Route {
  const rnd = random(seed);
  const end = r.t + n;
  let i = 0;
  while (r.t < end) {
    r.stick(Math.round(rnd() * 100 - 50), Math.round(rnd() * 100 - 50)).wait(400).stick(0, 0).wait(300).button(300);
    if (rnd() < 0.2) r.key(keys[i++ % keys.length]!, 20, 200);
  }
  return r;
}

/** the Proving Ground room (~170000), the ship chosen, launched: the cockpit by ~180000 */
function provingLaunch(ship: number): Route {
  const r = concourse().click(20, 60).at(170000);
  for (let i = 0; i < ship; i++) r.click(192, 165, 1500);
  return r.click(290, 60, 10000);
}

function proving(ship: number, film: boolean): string {
  const r = provingLaunch(ship).key("backspace", 30, 400);
  for (const [x, y] of [[40, 0], [0, 40], [-40, 0], [0, -40], [60, 60], [0, 0]] as const) r.stick(x, y).wait(400).button(200);
  r.key("space", 60).key("lmb", 60);
  for (const k of "t y r u i o a s d f g w x c m 1 2 3 4 5 6 7 8 9 0 [ ] = - tab f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 p p".split(" ")) r.key(k, 20);
  // not v, b, n: after the keys above they open the flight recorder's view (the film branch covers it),
  // and nothing here leaves it again
  r.key("h", 20, 12000); // abort: "view your flight recorder film (Y/N)?"
  if (film) {
    r.key("y", 30, 3000);
    for (const [x, y] of [[103, 7], [64, 7], [130, 7], [200, 150], [50, 170], [100, 170], [160, 100]] as const) r.click(x, y, 1500);
    r.key("esc", 30, 15000);
  }
  else r.key("n", 30, 15000);
  return r.click(270, 100, 12000).quit(); // the debriefing's door: back in the Proving Ground room
}

function timeout(): string {
  const r = provingLaunch(0).key("backspace", 30, 1000);
  fight(r, 136000, 7, ["t"]);
  return r.wait(14000).click(270, 100, 12000).quit();
}

/** briefing, pilot assignment and launch: the cockpit ~10000 ticks after the last click */
function mission(r: Route, briefingButtons: boolean): Route {
  if (briefingButtons) for (const [x, y] of [[210, 187], [210, 187], [105, 187], [110, 155], [200, 155], [155, 155], [200, 155]] as const) r.click(x, y);
  r.click(305, 120, 9000); // the pilot assignment
  if (briefingButtons) for (const [x, y] of [[232, 99], [232, 99], [87, 99], [120, 133], [232, 187], [87, 187]] as const) r.click(x, y);
  return r.click(290, 100, 10000).key("backspace", 30, 1000);
}

function inflightOptions(r: Route): Route {
  r.key("esc", 30, 2000);
  for (const [x, y] of [[115, 37], [115, 57], [80, 77], [235, 77], [110, 100], [235, 100], [285, 100], [160, 123], [160, 143], [160, 163]] as const) {
    r.click(x, y, 700).click(x, y, 700); // each toggle twice: as it was
  }
  return r.click(302, 13, 1700).click(302, 13, 1700).click(16, 13, 1700).click(80, 185, 3000); // pages, Return to Simulator
}

function tod(exit: boolean): string {
  const r = mission(concourse().click(240, 70, 4000).click(280, 200).at(186000), true);
  if (exit) return r.key("esc", 30, 2000).click(230, 185, 8000).quit(); // Exit to DOS: the program ends
  fight(r, 30000, 3);
  inflightOptions(r);
  fight(r, 30000, 4);
  return r.alt("e", 22000).click(270, 100, 12000).quit(); // eject, the debriefing, back to the briefing
}

function historical(category: number, missionNo: number): string {
  const r = concourse().click(160, 50).at(175000);
  for (let i = 0; i < category; i++) r.click(212, 161);
  for (let i = 0; i < missionNo; i++) r.click(212, 185);
  r.click(305, 120, 8000); // the briefing
  mission(r, false);
  fight(r, 60000, category * 10 + missionNo);
  return r.alt("e", 22000).click(270, 100, 12000).quit();
}

export function route(args: string[]): string {
  const [name, a, b] = args;
  switch (name) {
    case "concourse": return concourse().wait(1000).quit();
    case "proving": return proving(Number(a ?? 0), b === "film" || a === "film");
    case "timeout": return timeout();
    case "tod": return tod(false);
    case "exit": return tod(true);
    case "historical": return historical(Number(a ?? 0), Number(b ?? 0));
  }
  throw new Error(`unknown route ${name}: concourse, proving [ship] [film], timeout, tod, exit, historical <category> <mission>`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(route(process.argv.slice(2)));
}
