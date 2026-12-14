# kern/budget.py — budget per analist-run (ext43): max_time, max_tokens, max_api_calls. Een contextvar draagt het lopende
# budget; de luisteraar op kern.hooks.oproep_klaar telt tokens en AI-seconden, kern.bronnen telt API-oproepen.
import time, contextvars, contextlib

HUIDIG = contextvars.ContextVar("aiverslag_budget", default=None)
_REG = {"ok": False}


class Op(Exception):
    """Het budget is op (tijd, tokens of API-oproepen)."""


class Budget:
    def __init__(self, max_s=300, max_tokens=24000, max_api=40, reserve=0.25):
        self.max_s, self.max_tokens, self.max_api = float(max_s), int(max_tokens), int(max_api)
        self.reserve = float(reserve)
        self.t0 = time.monotonic()
        self.tokens = self.tok_in = self.tok_uit = 0
        self.api = 0
        self.ai_s = 0.0
        self.ai_n = 0

    # ------------------------------------------------ tellen
    def tel_tokens(self, tok_in=0, tok_uit=0):
        self.tok_in += int(tok_in or 0)
        self.tok_uit += int(tok_uit or 0)
        self.tokens = self.tok_in + self.tok_uit

    def tel_ai(self, s):
        self.ai_s += float(s or 0)
        self.ai_n += 1

    def tel_api(self, n=1):
        self.api += int(n)

    # ------------------------------------------------ toestand
    def verstreken(self):
        return time.monotonic() - self.t0

    def rest_s(self):
        return max(0.0, self.max_s - self.verstreken())

    def over(self, met_reserve=False):
        """Reden waarom het budget op is (of None). met_reserve: houd de reserve vrij voor het verhaal."""
        f = (1.0 - self.reserve) if met_reserve else 1.0
        if self.verstreken() >= self.max_s * f:
            return f"tijd ({int(self.verstreken())} s van {int(self.max_s)} s)"
        if self.tokens >= self.max_tokens * f:
            return f"tokens ({self.tokens} van {self.max_tokens})"
        if self.api >= self.max_api * (f if met_reserve else 1.0):
            return f"API-oproepen ({self.api} van {self.max_api})"
        return None

    def mag_api(self, n=1):
        return self.api + n <= self.max_api

    def gebruikt(self):
        return {"s": round(self.verstreken(), 1), "tokens": self.tokens, "tok_in": self.tok_in, "tok_uit": self.tok_uit,
                "api": self.api, "ai_s": round(self.ai_s, 1), "ai_n": self.ai_n}

    def grenzen(self):
        return {"max_s": self.max_s, "max_tokens": self.max_tokens, "max_api": self.max_api, "reserve": self.reserve}

    @contextlib.contextmanager
    def actief(self):
        registreer()
        t = HUIDIG.set(self)
        try:
            yield self
        finally:
            HUIDIG.reset(t)


def huidig():
    return HUIDIG.get()


def tel_api(n=1):
    b = HUIDIG.get()
    if b is not None:
        b.tel_api(n)


def _luister(p, r, s, fout):
    b = HUIDIG.get()
    if b is None:
        return
    r = r if isinstance(r, dict) else {}
    b.tel_tokens(r.get("prompt_eval_count") or 0, r.get("eval_count") or 0)
    b.tel_ai(s)


def registreer():
    if _REG["ok"]:
        return
    try:
        from . import hooks
        hooks.op_oproep(_luister)
        _REG["ok"] = True
    except Exception:
        pass
