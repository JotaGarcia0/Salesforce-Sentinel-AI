"""Token pricing (USD per million tokens). Configurable: prices change, so the built-in table is only a
convenience default and MUST be verified against the provider's current price list."""

from __future__ import annotations

import json

from pydantic import BaseModel

from sentinel.llm.types import Usage


class Price(BaseModel):
    input_per_mtok: float
    output_per_mtok: float
    cache_read_per_mtok: float | None = None
    cache_write_per_mtok: float | None = None


# Unverified defaults (Sonnet-class list prices at the time of writing). Override with SENTINEL_LLM_PRICES_JSON.
_DEFAULTS: dict[str, Price] = {
    "claude-sonnet": Price(input_per_mtok=3.0, output_per_mtok=15.0, cache_read_per_mtok=0.3, cache_write_per_mtok=3.75),
}


class PriceTable:
    def __init__(self, overrides_json: str | None = None):
        self.prices = dict(_DEFAULTS)
        if overrides_json:
            for prefix, p in json.loads(overrides_json).items():
                self.prices[prefix] = Price.model_validate(p)

    def lookup(self, model: str) -> Price | None:
        best = None
        for prefix, price in self.prices.items():
            if model.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
                best = (prefix, price)
        return best[1] if best else None

    def cost(self, model: str, usage: Usage) -> float | None:
        p = self.lookup(model)
        if p is None:
            return None
        cr = p.cache_read_per_mtok if p.cache_read_per_mtok is not None else p.input_per_mtok
        cw = p.cache_write_per_mtok if p.cache_write_per_mtok is not None else p.input_per_mtok
        return (
            usage.input_tokens * p.input_per_mtok
            + usage.output_tokens * p.output_per_mtok
            + usage.cache_read_tokens * cr
            + usage.cache_write_tokens * cw
        ) / 1_000_000
