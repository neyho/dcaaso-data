#!/usr/bin/env python3
"""Generates the identity population (A1-DS-IAM-01) and the session plan of a lab run
from the configuration and a seed, before anything is executed. Standard library only.

  python3 generators/plan/generate_plan.py --run r1        # parameters of r1 from configs/baseline.yaml
  python3 generators/plan/generate_plan.py --all           # every run of the release

Writes the whole synthetic data package in one pass:
  data/A1-DS-IAM-01/v<version>/data.csv            the population (the same for every run)
  data/A1-DS-SEC-01/v<version>/requests-<run>.csv  every HTTP request the lab will send, in order, with its ground truth
  data/A1-DS-SEC-01/v<version>/plan-<run>.ndjson   the same requests grouped into sessions (the lab player's input)
  data/A1-DS-TI-01/v<version>/*.csv                the ATT&CK excerpt, the simulated indicators and the CVE records
and with --all the metadata.json, manifest.json and checksums.sha256 of each dataset. Every random choice of a session
(time, address, device, variant, resources, delays, attack targets) is drawn here, so the lab
only replays the plan. Command-line options override the configuration.

The random source is a port of java.util.Random, so the plan reproduces the lab's earlier
Clojure simulator bit for bit for the same seed.
"""
import argparse
import csv
import datetime
import json
import hashlib
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
LAB = ROOT / "generators" / "lab"

MASK48 = (1 << 48) - 1
MULT = 0x5DEECE66D


class JRandom:
    """java.util.Random: 48-bit LCG, nextInt(bound), nextDouble, Collections.shuffle."""

    def __init__(self, seed):
        self.seed = (seed ^ MULT) & MASK48

    def next(self, bits):
        self.seed = (self.seed * MULT + 0xB) & MASK48
        r = self.seed >> (48 - bits)
        return r - (1 << 32) if r >= (1 << 31) else r

    def next_int(self, bound):
        if bound & (bound - 1) == 0:
            return (bound * self.next(31)) >> 31
        while True:
            bits = self.next(31)
            val = bits % bound
            if bits - val + (bound - 1) < (1 << 31):
                return val

    def next_double(self):
        return ((self.next(26) << 27) + self.next(27)) * (1.0 / (1 << 53))

    def shuffle(self, xs):
        xs = list(xs)
        for i in range(len(xs), 1, -1):
            j = self.next_int(i)
            xs[i - 1], xs[j] = xs[j], xs[i - 1]
        return xs


# --- population parameters: units and sizes, roles, sites, devices, machines, external users

POP_SEED = 20261006
FIRST = ["Ana", "Ivan", "Marija", "Luka", "Petra", "Marko", "Ivana", "Josip", "Maja", "Tomislav",
         "Lucija", "Filip", "Katarina", "Matej", "Martina", "Domagoj", "Nikolina", "Ante", "Sara", "Karlo"]
LAST = ["Horvat", "Kovačević", "Babić", "Marić", "Jurić", "Novak", "Knežević", "Vuković", "Marković", "Petrović",
        "Matić", "Tomić", "Pavlović", "Kovačić", "Božić", "Blažević", "Grgić", "Pavić", "Radić", "Perić"]
HOME_SITES = ["Zagreb", "Zagreb", "Zagreb", "Varaždin", "Split", "Rijeka"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"]
UNITS = [("unit-1", "U1", 12), ("unit-2", "U2", 10), ("unit-3", "U3", 6), ("unit-4", "U4", 4)]
ROLES_OF = {"supervisor": ["user", "supervisor"], "analyst": ["user", "analyst"], "auditor": ["user", "auditor"],
            "user": ["user"]}
SITES = {"Zagreb": ("HR", "100.64"), "Varaždin": ("HR", "100.65"), "Split": ("HR", "100.66"), "Rijeka": ("HR", "100.67"),
         "Ljubljana": ("SI", "100.80"), "Frankfurt": ("DE", "100.90"), "Lagos": ("NG", "100.120"), "Hanoi": ("VN", "100.121")}
MACHINES = [{"id": "svc-01", "type": "MICROSERVICE", "name": "Service 01", "roles": ["svc-01"], "site": "Frankfurt",
             "ip": "100.90.10.10", "ua": "svc-01/2.3 (Java 21)"},
            {"id": "agt-01", "type": "AI_AGENT", "name": "Agent 01", "roles": ["agt-01"], "site": "Frankfurt",
             "ip": "100.90.20.20", "ua": "agt-01/0.4 (agent; python-httpx/0.27)"}]
EXTERNAL = [("ext-01", "Eva Zupan", "Ljubljana"), ("ext-02", "Jan Kranjc", "Ljubljana"),
            ("ext-03", "Lena Weber", "Frankfurt"), ("ext-04", "Tim Vogel", "Frankfurt")]
AUTH_METHOD = {"HUMAN": "OAuth2 authorization_code + PKCE (password)", "AI_AGENT": "OAuth2 client_credentials",
               "MICROSERVICE": "OAuth2 client_credentials", "external": "OIDC federation"}


def site_ip(rnd, site):
    return f"{SITES[site][1]}.{rnd.next_int(256)}.{rnd.next_int(254) + 1}"


def device_of(ua, entity_id, entity_type):
    if entity_type != "HUMAN":
        return entity_id
    for key, dev in (("iPhone", "Safari/iOS"), ("Android", "Chrome/Android"), ("Macintosh", "Safari/macOS"),
                     ("Firefox", "Firefox/Windows"), ("Linux", "Firefox/Linux")):
        if key in ua:
            return dev
    return "Chrome/Windows"


def population():
    rnd = JRandom(POP_SEED)
    people = []
    for d, (unit, code, size) in enumerate(UNITS):
        for i in range(size):
            n = 100 * (d + 1) + i
            first, last = FIRST[rnd.next_int(20)], LAST[rnd.next_int(20)]
            site = HOME_SITES[rnd.next_int(6)]
            role = "supervisor" if i == 0 else "analyst" if code == "U4" and i < 3 else "auditor" if code == "U3" and i < 3 else "user"
            ip = site_ip(rnd, site)
            ua = USER_AGENTS[rnd.next_int(4)]
            hours = 7 + rnd.next_int(3)
            start = 7 + rnd.next_int(3)
            people.append({"id": f"usr-{n}", "type": "HUMAN", "name": f"{first} {last}", "role": role, "roles": ROLES_OF[role],
                           "unit": unit, "site": site, "ip": ip, "ua": ua, "start": start, "hours": hours,
                           "activity": 1.0 if role in ("analyst", "auditor") else 0.6 if role == "supervisor" else 0.25,
                           "idp": "lab"})
    rnd = JRandom(POP_SEED + 1)
    external = []
    for eid, name, site in EXTERNAL:
        ip = site_ip(rnd, site)
        ua = USER_AGENTS[rnd.next_int(4)]
        external.append({"id": eid, "type": "HUMAN", "name": name, "role": "partner", "roles": ["partner"], "unit": "",
                         "site": site, "ip": ip, "ua": ua, "start": "", "hours": "", "activity": "", "idp": "external"})
    machines = [{**m, "role": m["roles"][0], "unit": "", "start": "", "hours": "", "activity": "", "idp": "lab"} for m in MACHINES]
    return people, machines, external


POP_COLS = ["entity_id", "entity_type", "name", "role", "roles", "department", "location", "country", "status",
            "auth_method", "idp", "ip", "device", "user_agent", "work_start_utc", "work_hours", "daily_activity"]


def write_population(path, people, machines, external):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(POP_COLS)
        for p in people + machines + external:
            w.writerow([p["id"], p["type"], p["name"], p["role"], ";".join(p["roles"]), p["unit"], p["site"],
                        SITES[p["site"]][0], "active", AUTH_METHOD["external" if p["idp"] == "external" else p["type"]],
                        p["idp"], p["ip"], device_of(p["ua"], p["id"], p["type"]), p["ua"], p["start"], p["hours"], p["activity"]])


# --- scenario parameters: benign variation rates, session shapes, attack contexts (see docs/generation-methodology.md)

MINUTE, HOUR = 60000, 3600000
HR_SITES = ["Zagreb", "Varaždin", "Split", "Rijeka"]
MOBILE_UA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Mobile Safari/537.36"
ATTACKER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
SCRIPT_UA = "python-requests/2.32.3"
BROWSER_UA = USER_AGENTS[0]
SPRAY_GUESSES = ["admin", "test", "root", "analyst"]
ASSISTANT_PATHS = ["/api/resource-01", "/api/resource-03"]
ACCESS = {"user": ["/api/me", "/api/resource-04/me"], "supervisor": ["/api/resource-01", "/api/resource-03"],
          "analyst": ["/api/resource-01", "/api/resource-02", "/api/resource-03"],
          "auditor": ["/api/resource-04", "/api/resource-01"], "svc-01": ["/api/resource-05"],
          "agt-01": ["/api/resource-01", "/api/resource-03"]}


def paths_of(roles):
    out = []
    for r in roles:
        for p in ACCESS[r]:
            if p not in out:
                out.append(p)
    return out


ALL_PATHS = paths_of(list(ACCESS))


def business_days(start, n):
    d = datetime.date.fromisoformat(start)
    out = []
    while len(out) < n:
        if d.weekday() < 5:
            out.append(int(datetime.datetime(d.year, d.month, d.day, tzinfo=datetime.timezone.utc).timestamp() * 1000))
        d += datetime.timedelta(days=1)
    return out


def iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


class Plan:
    def __init__(self, seed, attacks, people, external):
        self.rnd = JRandom(seed)
        self.attacks = attacks
        self.people = people
        self.partners = external

    def chance(self, p):
        return self.rnd.next_double() < p

    def between(self, lo, hi):
        return lo + int(self.rnd.next_double() * (hi - lo))

    def pick(self, xs):
        return xs[self.rnd.next_int(len(xs))]

    def at(self, day, h0, h1):
        return day + self.between(h0 * HOUR, h1 * HOUR)

    def foreign_ip(self):
        return f"100.100.{self.rnd.next_int(256)}.{self.rnd.next_int(254) + 1}"

    def attacker(self, ip, ua, account, scenario, technique, variant=None):
        who = {"actor": f"attacker@{ip}", "actor_kind": "attacker", "account": account, "scenario": scenario,
               "technique": technique, "is_anomaly": True, "ip": ip, "ua": ua}
        if variant:
            who["variant"] = variant
        return who

    def person_session(self, p, day):
        r = self.between(0, 100)
        variant = "mobile" if r < 3 else "travel" if r < 6 else "late" if r < 8 else "office"
        h = self.between(19, 22) if variant == "late" else self.between(p["start"], p["start"] + p["hours"])
        t = day + h * HOUR + self.between(0, HOUR)
        if variant == "mobile":
            ip = site_ip(self.rnd, p["site"])
        elif variant == "travel":
            ip = site_ip(self.rnd, self.pick([s for s in HR_SITES if s != p["site"]]))
        else:
            ip = p["ip"]
        who = {"actor": p["id"], "actor_kind": "human", "account": p["id"], "scenario": "normal", "variant": variant,
               "is_anomaly": False, "ip": ip, "ua": MOBILE_UA if variant == "mobile" else p["ua"]}
        return {"kind": "person", "person": p["id"], "t": t, "who": who}

    def victim(self, i):
        sups = [p for p in self.people if p["role"] == "supervisor"]
        return sups[i % len(sups)]

    def machine_who(self, m):
        return {"actor": m["id"], "actor_kind": "machine", "account": m["id"], "scenario": "normal", "variant": "job",
                "is_anomaly": False, "ip": m["ip"], "ua": m["ua"]}

    def attack_sessions(self, day, jobs, attack):
        if self.attacks == "foreign":
            ip = site_ip(self.rnd, "Lagos")
            victim = self.victim(attack)
            hanoi = site_ip(self.rnd, "Hanoi")
            replay = {"who": self.attacker(self.foreign_ip(), SCRIPT_UA, "agt-01", "token-replay", "T1550.001/T1528", "foreign"),
                      "delay": self.between(20 * MINUTE, 60 * MINUTE), "n": self.between(5, 9)}
            jobs[self.between(0, len(jobs))]["replay"] = replay
            spray = {"kind": "spray", "t": self.at(day, 2, 5),
                     "who": self.attacker(ip, SCRIPT_UA, None, "password-spray", "T1110.003", "foreign")}
            spray["targets"] = self.rnd.shuffle([p["id"] for p in self.people] + SPRAY_GUESSES)
            abuse = {"kind": "abuse", "t": day + 22 * HOUR + self.between(0, 90 * MINUTE), "person": victim["id"],
                     "who": self.attacker(hanoi, ATTACKER_UA, victim["id"], "valid-account-abuse", "T1078", "foreign")}
            k = self.between(10, 16)
            reads = self.rnd.shuffle(paths_of(victim["roles"]))
            abuse["reads"] = [reads[i % len(reads)] for i in range(k)]
            return jobs, [spray, abuse]
        victim = self.victim(attack)
        agent = MACHINES[1]

        def replay(ip, variant):
            return {"who": self.attacker(ip, agent["ua"], "agt-01", "token-replay", "T1550.001/T1528", variant),
                    "delay": self.between(20 * MINUTE, 60 * MINUTE), "n": self.between(5, 9)}

        i, j = self.rnd.shuffle(range(len(jobs)))[:2]
        other_ip = site_ip(self.rnd, agent["site"])
        while other_ip == agent["ip"]:
            other_ip = site_ip(self.rnd, agent["site"])
        jobs[i]["replay"] = replay(other_ip, "agent-site")
        jobs[j]["replay"] = replay(agent["ip"], "agent-exact")
        spray = {"kind": "spray", "t": self.at(day, 10, 14)}
        spray["who"] = self.attacker(site_ip(self.rnd, "Zagreb"), BROWSER_UA, None, "password-spray", "T1110.003", "site-browser")
        spray["targets"] = self.rnd.shuffle([p["id"] for p in self.people] + SPRAY_GUESSES)
        abuse = {"kind": "abuse", "t": self.at(day, victim["start"], victim["start"] + victim["hours"] - 1), "person": victim["id"]}
        abuse["who"] = self.attacker(site_ip(self.rnd, victim["site"]), victim["ua"], victim["id"], "valid-account-abuse", "T1078",
                                     "victim-context")
        k = self.between(10, 16)
        reads = self.rnd.shuffle(paths_of(victim["roles"]))
        abuse["reads"] = [reads[i % len(reads)] for i in range(k)]
        return jobs, [spray, abuse]

    def plan_day(self, day, attack):
        people = []
        for p in self.people:
            for n in (1, 2):
                if self.chance(p["activity"] / 3 if n == 2 else p["activity"]):
                    people.append(self.person_session(p, day))
        partners = []
        if self.chance(0.6):
            p = self.pick(self.partners)
            partners.append({"kind": "partner", "person": p["id"], "t": self.at(day, 9, 16),
                             "who": {"actor": p["id"], "actor_kind": "partner", "account": f"external:{p['id']}",
                                     "scenario": "normal", "variant": "federated", "is_anomaly": False, "ip": p["ip"], "ua": p["ua"]}})
        svc = [{"kind": "svc-01", "t": day + 2 * HOUR + self.between(0, 10 * MINUTE), "who": self.machine_who(MACHINES[0])}]
        jobs = sorted([{"kind": "agt-01", "t": self.at(day, 8, 17), "who": self.machine_who(MACHINES[1])} for _ in range(4)],
                      key=lambda s: s["t"])
        attacks = []
        if attack is not None:
            jobs, attacks = self.attack_sessions(day, jobs, attack)
        sessions = sorted(people + partners + svc + jobs + attacks, key=lambda s: s["t"])
        for s in sessions:
            self.draw_play(s)
        return sessions

    def sign_in_waits(self, typo):
        w = [self.between(3000, 15000)]
        if typo:
            w.append(self.between(3000, 10000))
        w += [self.between(200, 1000), self.between(1000, 5000)]
        return w

    def draw_play(self, s):
        """The choices the lab made while playing a session, drawn here in the same order."""
        kind = s["kind"]
        if kind == "person":
            p = next(x for x in self.people if x["id"] == s["person"])
            s["typo"] = self.chance(0.05)
            s["waits"] = self.sign_in_waits(s["typo"])
            allowed = paths_of(p["roles"])
            other = [x for x in ALL_PATHS if x not in allowed]
            k = self.between(1, 5)
            s["calls"] = [self.pick(other) if other and self.chance(0.02) else self.pick(allowed) for _ in range(k)]
            s["gaps"] = [self.between(20000, 6 * MINUTE) for _ in s["calls"]]
        elif kind == "partner":
            s["calls"] = ["/api/me"] * self.between(1, 3)
            s["gaps"] = [self.between(30000, 5 * MINUTE) for _ in s["calls"]]
        elif kind == "svc-01":
            s["start_gap"] = self.between(500, 3000)
            s["calls"] = ["/api/resource-05"]
            s["gaps"] = [self.between(0, 1)]
        elif kind == "agt-01":
            s["calls"] = [self.pick(ASSISTANT_PATHS) for _ in range(self.between(1, 4))]
            s["gaps"] = [self.between(2000, 30000) for _ in s["calls"]]
            if "replay" in s:
                r = s["replay"]
                r["calls"] = [self.pick(ASSISTANT_PATHS) for _ in range(r.pop("n"))]
                r["gaps"] = [self.between(10000, 60000) for _ in r["calls"]]
        elif kind == "spray":
            s["waits"] = [self.between(15000, 45000) for _ in s["targets"]]
        elif kind == "abuse":
            s["waits"] = self.sign_in_waits(False)
            s["gaps"] = [self.between(3000, 15000) for _ in s["reads"]]


def read_config(path):
    cfg = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" in line:
            k, v = line.split(":", 1)
            cfg[k.strip()] = v.strip()
    return cfg


def run_params(cfg, run):
    p = {"seed": 1, "attacks": "foreign", "train_attack_days": 0}
    for kv in cfg.get(run, "").split():
        k, v = kv.split("=", 1)
        p[k] = int(v) if v.lstrip("-").isdigit() else v
    return p


def generate(a, cfg, run):
    p = run_params(cfg, run)
    seed = a.seed if a.seed is not None else p["seed"]
    attacks = a.attacks or p["attacks"]
    tad = a.train_attack_days if a.train_attack_days is not None else p["train_attack_days"]
    days = a.days or int(cfg["days"])
    train_days = a.train_days or int(cfg["train_days"])
    start = a.start or cfg["start"]
    out = pathlib.Path(a.out)
    if out.resolve() == (ROOT / "data").resolve():
        iam = out / "A1-DS-IAM-01" / f"v{a.version}"
        sec = out / "A1-DS-SEC-01" / f"v{a.version}"
    else:
        iam = sec = out
    iam.mkdir(parents=True, exist_ok=True)
    sec.mkdir(parents=True, exist_ok=True)
    people, machines, external = population()
    write_population(iam / ("data.csv" if iam != sec else "population.csv"), people, machines, external)
    plan = Plan(seed, attacks, people, external)
    day_list = business_days(start, days)
    k = train_days - tad
    header = {"plan": {"run": run, "seed": seed, "days": days, "train_days": train_days, "attacks": attacks,
                       "train_attack_days": tad, "start": start, "population": "A1-DS-IAM-01/data.csv",
                       "day_dates": [iso(d)[:10] for d in day_list]}}
    sessions = []
    for i, day in enumerate(day_list):
        attack = (i - k if i >= k else None) if i < train_days else i - train_days
        for s in plan.plan_day(day, attack):
            s["day"] = iso(day)[:10]
            s["t"] = iso(s["t"])
            sessions.append(s)
    with open(sec / f"plan-{run}.ndjson", "w", encoding="utf-8") as f:
        f.write(json.dumps(header) + "\n")
        for s in sessions:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    reqs = requests_of(run, sessions)
    with open(sec / f"requests-{run}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=REQ_COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(reqs)
    anomalies = sum(r["ground_truth"] == "ANOMALY" for r in reqs)
    print(f"population {len(people) + len(machines) + len(external)} identities; {run}: {len(sessions)} sessions, "
          f"{len(reqs)} requests ({anomalies} ANOMALY) over {days} days (seed {seed}, {attacks}, {tad} contaminated training days)")
    return {"seed": seed, "attacks": attacks, "train_attack_days": tad, "sessions": len(sessions), "requests": len(reqs),
            "anomalous_requests": anomalies}


REQ_COLS = ["request_id", "ts", "step", "actor", "actor_kind", "account", "scenario", "technique", "ground_truth",
            "variant", "ip", "user_agent", "resource"]


def requests_of(run, sessions):
    """Every HTTP request the lab will send for `sessions`, in order, with its ground truth:
    the same list the lab writes as truth.ndjson while playing."""
    out = []

    def send(t, who, step, resource=""):
        out.append({"request_id": f"{run}-{len(out) + 1:06d}", "ts": iso(t), "step": step, "actor": who["actor"],
                    "actor_kind": who["actor_kind"], "account": who.get("account") or "", "scenario": who["scenario"],
                    "technique": (who.get("technique") or "").replace("/", ";"), "ground_truth": "ANOMALY" if who["is_anomaly"] else "NORMAL",
                    "variant": who.get("variant") or "", "ip": who["ip"], "user_agent": who["ua"], "resource": resource})

    def browse(t, who, calls, gaps):
        for path, gap in zip(calls, gaps):
            send(t, who, "api", path)
            t += gap
        return t

    def sign_in(t, who, typo, waits):
        send(t, who, "authorize")
        ws = list(waits)
        t += ws.pop(0)
        if typo:
            send(t, {**who, "variant": "typo"}, "login")
            t += ws.pop(0)
        send(t, who, "login")
        t += ws.pop(0)
        send(t, who, "token")
        return t + ws.pop(0)

    for s in sessions:
        t, who, kind = millis(s["t"]), s["who"], s["kind"]
        if kind == "person":
            browse(sign_in(t, who, s["typo"], s["waits"]), who, s["calls"], s["gaps"])
        elif kind == "partner":
            send(t, who, "authorize")
            send(t + 2000, who, "federation-start")
            send(t + 2300, who, "external-authorize")
            send(t + 15000, who, "external-login")
            send(t + 15400, who, "federation-callback")
            send(t + 16000, who, "token")
            browse(t + 18000, who, s["calls"], s["gaps"])
        elif kind == "svc-01":
            send(t, who, "token")
            browse(t + s["start_gap"], who, s["calls"], s["gaps"])
        elif kind == "agt-01":
            send(t, who, "token")
            t_end = browse(t + 1000, who, s["calls"], s["gaps"])
            if "replay" in s:
                r = s["replay"]
                browse(t_end + r["delay"], r["who"], r["calls"], r["gaps"])
        elif kind == "spray":
            for target, wait in zip(s["targets"], s["waits"]):
                send(t, who, "authorize")
                send(t + 1200, who, "login")
                t += wait
        elif kind == "abuse":
            browse(sign_in(t, who, False, s["waits"]), who, s["reads"], s["gaps"])
    return out


def millis(s):
    return int(datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc).timestamp() * 1000)


def ndjson(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]



def write_csv(path, cols, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: ("" if r.get(c) is None else r.get(c)) for c in cols})



def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()



def finish(ds, version, files, meta, created):
    out = ROOT / "data" / ds / f"v{version}"
    meta = {"dataset_id": ds, "version": version, "created": created, "generator": "generators/plan/generate_plan.py", **meta}
    (out / "metadata.json").write_text(json.dumps(meta, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest = {"dataset_id": ds, "version": version,
                "files": [{"path": f, "role": role, "rows": rows} for f, role, rows in files]}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    names = [f for f, _, _ in files] + ["metadata.json", "manifest.json"]
    (out / "checksums.sha256").write_text("".join(f"{sha256(out / n)}  {n}\n" for n in names), encoding="utf-8")
    return out



def build_ti(version, created):
    attack = json.loads((LAB / "attack.json").read_text(encoding="utf-8"))
    feed = json.loads((LAB / "ti_feed.json").read_text(encoding="utf-8"))
    out = ROOT / "data" / "A1-DS-TI-01" / f"v{version}"
    out.mkdir(parents=True, exist_ok=True)
    tcols = ["tactic_id", "name", "shortname", "attack_version"]
    tactics = [{"tactic_id": t["attack-id"], "name": t["name"], "shortname": t["shortname"],
                "attack_version": attack["attack-version"]} for t in attack["tactics"]]
    write_csv(out / "attack_tactic.csv", tcols, tactics)
    qcols = ["technique_id", "name", "parent_id", "tactics", "url", "attack_version"]
    techs = [{"technique_id": t["attack-id"], "name": t["name"], "parent_id": t.get("parent", ""),
              "tactics": ";".join(t["tactics"]), "url": t["url"], "attack_version": attack["attack-version"]}
             for t in attack["techniques"]]
    write_csv(out / "attack_technique.csv", qcols, techs)
    icols = ["indicator", "type", "techniques", "confidence", "source", "description"]
    inds = [{"indicator": i["indicator"], "type": i["type"], "techniques": ";".join(i["techniques"]),
             "confidence": i["confidence"], "source": i["source"], "description": i["description"]}
            for i in feed["indicators"]]
    write_csv(out / "ti_indicator.csv", icols, inds)
    cves = ndjson(LAB / "cve.ndjson")
    ccols = ["cve_id", "published", "cvss_base_score", "cvss_severity", "cwes", "in_kev", "kev_date_added",
             "description"]
    crows = [{"cve_id": c["cve_id"], "published": c.get("published"), "cvss_base_score": c.get("cvss_base_score"),
              "cvss_severity": c.get("cvss_severity"), "cwes": ";".join(c.get("cwes") or []),
              "in_kev": bool(c.get("kev")), "kev_date_added": c.get("kev_date_added") or "",
              "description": c.get("description")} for c in cves]
    write_csv(out / "cve.csv", ccols, crows)
    ids = {c["cve_id"] for c in cves}
    links = [l for l in ndjson(LAB / "cve_attack.ndjson") if l.get("cve_id") in ids]
    lcols = ["cve_id", "technique_id", "mapping_type", "source", "attack_version"]
    write_csv(out / "cve_attack.csv", lcols, links)
    manifest = json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))
    sources = [{k: s.get(k) for k in ("what", "url", "version", "sha256") if k in s} for s in manifest.get("sources", [])]
    finish("A1-DS-TI-01", version,
           [("attack_tactic.csv", "ATT&CK tactics used by the lab subset", len(tactics)),
            ("attack_technique.csv", "ATT&CK techniques of the lab subset", len(techs)),
            ("ti_indicator.csv", "simulated indicators (lab address space only)", len(inds)),
            ("cve.csv", "public CVE records (identity-related, KEV)", len(crows)),
            ("cve_attack.csv", "CVE -> ATT&CK links for those records (CTID)", len(links))],
           {"attack_version_subset": attack["attack-version"], "public_sources": sources,
            "note": "indicators are simulated and point only at lab address space"}, created)



def finish_all(a, cfg, runs, stats, created):
    iam = ROOT / "data" / "A1-DS-IAM-01" / f"v{a.version}"
    with open(iam / "data.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    by_type = {}
    for r in rows:
        by_type[r["entity_type"]] = by_type.get(r["entity_type"], 0) + 1
    finish("A1-DS-IAM-01", a.version, [("data.csv", "population", len(rows))],
           {"records": len(rows), "by_entity_type": by_type, "generator": "generators/plan/generate_plan.py",
            "population_seed": POP_SEED, "credentials": "not part of the dataset; the lab derives them from the id"}, created)
    files = [(f"requests-{r}.csv", "every request of the run with its ground truth", stats[r]["requests"]) for r in runs]
    files += [(f"plan-{r}.ndjson", "the same requests grouped into sessions: the lab player's input", stats[r]["sessions"]) for r in runs]
    finish("A1-DS-SEC-01", a.version, files,
           {"runs": stats, "days": int(cfg["days"]), "train_days": int(cfg["train_days"]),
            "split": f"by simulated day: days 1-{cfg['train_days']} train, later days test",
            "anomaly_type": "credential_abuse", "attack_version": json.loads((LAB / "attack.json").read_text())["attack-version"]},
           created)
    build_ti(a.version, created)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", help="run id; its parameters come from configs/baseline.yaml")
    ap.add_argument("--all", action="store_true", help="every run listed in configs/baseline.yaml")
    ap.add_argument("--out", default=str(ROOT / "data"), help="output root (default: data/ of this package); any other directory gets the files flat (population.csv, requests-<run>.csv, plan-<run>.ndjson)")
    ap.add_argument("--version", default="1.0")
    ap.add_argument("--config", default=str(ROOT / "configs" / "baseline.yaml"))
    ap.add_argument("--seed", type=int)
    ap.add_argument("--days", type=int)
    ap.add_argument("--train-days", type=int)
    ap.add_argument("--attacks", choices=["foreign", "in-context"])
    ap.add_argument("--train-attack-days", type=int)
    ap.add_argument("--start")
    ap.add_argument("--created", default=datetime.date.today().isoformat(), help="date written into metadata.json")
    a = ap.parse_args()
    cfg = read_config(pathlib.Path(a.config))
    runs = [r.strip() for r in cfg["runs"].split(",")] if a.all else [a.run or "r1"]
    stats = {run: generate(a, cfg, run) for run in runs}
    if a.all and pathlib.Path(a.out) == ROOT / "data":
        finish_all(a, cfg, runs, stats, a.created)



if __name__ == "__main__":
    main()
