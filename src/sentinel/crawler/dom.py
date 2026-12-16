"""In-page DOM extraction (runs inside the browser). Reads structure only - never field values or text input."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

# Walks the document and every OPEN shadow root. Stamps interactive elements with data-sentinel-id so they can
# be located again (Playwright CSS selectors pierce open shadow DOM). Form fields: name/type only, no values.
SNAPSHOT_JS = r"""
() => {
  window.__sentinelSeq = window.__sentinelSeq || 0;
  const out = {title: document.title || null, links: [], components: [], forms: [], actions: []};
  const comps = new Set();
  const visible = (el) => !!(el.getClientRects && el.getClientRects().length);
  const label = (el) => {
    const t = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') ||
               el.getAttribute('label') || el.getAttribute('data-label') || '').toString();
    return t.replace(/\s+/g, ' ').trim().slice(0, 80);
  };
  const walk = (root) => {
    for (const el of root.querySelectorAll('*')) {
      const tag = el.tagName.toLowerCase();
      if (tag.includes('-')) comps.add(tag);
      if (el.shadowRoot) walk(el.shadowRoot);
      const role = el.getAttribute('role');
      const href = tag === 'a' ? (el.getAttribute('href') || '') : null;
      if (tag === 'a' && href && !href.startsWith('#') && !href.toLowerCase().startsWith('javascript:')) {
        out.links.push(el.href);
        if (role !== 'tab' && role !== 'button') continue;
      }
      if (tag === 'form') {
        const fields = [];
        for (const f of el.querySelectorAll('input,select,textarea')) {
          const n = f.getAttribute('name') || f.getAttribute('id') || '';
          fields.push(n ? `${n}:${f.type || f.tagName.toLowerCase()}` : (f.type || f.tagName.toLowerCase()));
        }
        out.forms.push({action: el.getAttribute('action'), method: (el.getAttribute('method') || 'GET').toUpperCase(), fields});
        continue;
      }
      const type = tag === 'input' ? (el.type || '').toLowerCase() : null;
      const isAction =
        tag === 'button' || (tag === 'input' && (type === 'submit' || type === 'button')) ||
        ['button', 'tab', 'menuitem', 'switch', 'link'].includes(role) ||
        (tag === 'a' && (!href || href.startsWith('#') || href.toLowerCase().startsWith('javascript:')) && (el.onclick || el.hasAttribute('onclick') || role));
      if (isAction && !el.disabled && visible(el)) {
        let id = el.getAttribute('data-sentinel-id');
        if (!id) { id = 's' + (++window.__sentinelSeq); el.setAttribute('data-sentinel-id', id); }
        const form = el.closest ? el.closest('form') : null;
        out.actions.push({
          id, tag, role, type: type || (tag === 'button' ? (el.getAttribute('type') || 'submit').toLowerCase() : null),
          label: label(el), inForm: !!form, formMethod: form ? (form.getAttribute('method') || 'GET').toUpperCase() : null,
        });
      }
    }
  };
  walk(document);
  out.components = Array.from(comps).sort();
  return out;
}
"""


class RawAction(BaseModel):
    id: str
    tag: str
    role: str | None = None
    type: str | None = None
    label: str = ""
    inForm: bool = False  # noqa: N815 - mirrors the JS payload
    formMethod: str | None = None  # noqa: N815


class RawForm(BaseModel):
    action: str | None = None
    method: str = "GET"
    fields: list[str] = Field(default_factory=list)


class DomSnapshot(BaseModel):
    title: str | None = None
    links: list[str] = Field(default_factory=list)
    components: list[str] = Field(default_factory=list)
    forms: list[RawForm] = Field(default_factory=list)
    actions: list[RawAction] = Field(default_factory=list)


def take_snapshot(page: Any) -> DomSnapshot:
    return DomSnapshot.model_validate(page.evaluate(SNAPSHOT_JS))
