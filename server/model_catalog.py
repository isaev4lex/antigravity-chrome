"""
Dynamic LanguageServerService model catalog, default model resolution, effort ordering,
and quota parsing with zero CLI subprocesses and zero hardcoded model names.

License: Apache-2.0
"""
from __future__ import annotations

import re
from typing import Any

MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,80}$")


class LanguageServerModelCatalog:
    """Parses live Antigravity LanguageServerService model, effort, default, and quota payloads."""

    @staticmethod
    def _extract_avail_root(avail_payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(avail_payload, dict):
            return {}
        resp = avail_payload.get("response")
        return resp if isinstance(resp, dict) else avail_payload

    @classmethod
    def _build_placeholder_map(
        cls,
        raw_models: dict[str, Any],
    ) -> dict[str, tuple[str, dict[str, Any]]]:
        by_placeholder: dict[str, tuple[str, dict[str, Any]]] = {}
        for mid in sorted(raw_models.keys()):
            info = raw_models.get(mid)
            if not isinstance(info, dict):
                continue
            placeholder = str(info.get("model") or "").strip()
            if not placeholder:
                continue
            existing = by_placeholder.get(placeholder)
            if existing is None or ("tiered" in existing[0].lower() and "tiered" not in str(mid).lower()):
                by_placeholder[placeholder] = (str(mid), info)
        return by_placeholder

    @classmethod
    def parse_ls_model_catalog(
        cls,
        avail_payload: dict[str, Any],
        cascade_payload: dict[str, Any],
    ) -> tuple[list[dict[str, str]], list[str]]:
        avail_root = cls._extract_avail_root(avail_payload)
        raw_models = avail_root.get("models") if isinstance(avail_root.get("models"), dict) else {}
        by_placeholder = cls._build_placeholder_map(raw_models)

        candidates: list[tuple[str, str, dict[str, Any]]] = []
        cascade_cfgs = cascade_payload.get("clientModelConfigs") if isinstance(cascade_payload, dict) else None
        if isinstance(cascade_cfgs, list) and cascade_cfgs:
            for cfg in cascade_cfgs:
                if not isinstance(cfg, dict):
                    continue
                alias = cfg.get("modelOrAlias") if isinstance(cfg.get("modelOrAlias"), dict) else {}
                ph = str(alias.get("model") or "").strip()
                matched = by_placeholder.get(ph)
                if matched is None:
                    continue
                mid, info = matched
                label = str(cfg.get("label") or info.get("displayName") or "").strip()
                candidates.append((mid, label, info))
        else:
            for mid, info in raw_models.items():
                if not isinstance(info, dict) or "tiered" in str(mid).lower():
                    continue
                label = str(info.get("displayName") or "").strip()
                if label:
                    candidates.append((str(mid), label, info))

        models: list[dict[str, str]] = []
        seen: set[str] = set()
        effort_levels: dict[str, tuple[int, int]] = {}
        for idx, (model_id, label, info) in enumerate(candidates):
            if not model_id or not label or not MODEL_ID_RE.match(model_id) or model_id in seen:
                continue
            if "orchestrator" in model_id.lower():
                continue
            seen.add(model_id)
            fam_match = re.match(r"^(.+?)\s*\(([^)]+)\)$", label)
            family = fam_match.group(1).strip() if fam_match else label
            variant = fam_match.group(2).strip() if fam_match else ""
            models.append({"id": model_id, "label": label, "family": family, "variant": variant})
            level = info.get("thinkingLevel")
            if variant and isinstance(level, int) and not isinstance(level, bool):
                vlow = variant.lower()
                prev = effort_levels.get(vlow)
                if prev is None or level < prev[0]:
                    effort_levels[vlow] = (level, idx if prev is None else prev[1])

        effort_order = [
            vlow for vlow, _meta in sorted(effort_levels.items(), key=lambda item: (item[1][0], item[1][1]))
        ]
        return (models, effort_order)

    @classmethod
    def extract_model_placeholders(
        cls,
        avail_payload: dict[str, Any],
        cascade_payload: dict[str, Any],
    ) -> dict[str, str]:
        """Maps canonical model IDs (e.g. 'gemini-4-neon-high') to internal MODEL_PLACEHOLDER_* enums."""
        avail_root = cls._extract_avail_root(avail_payload)
        raw_models = avail_root.get("models") if isinstance(avail_root.get("models"), dict) else {}
        by_placeholder = cls._build_placeholder_map(raw_models)

        mapping: dict[str, str] = {}
        for mid, info in raw_models.items():
            if not isinstance(info, dict):
                continue
            ph = str(info.get("model") or "").strip()
            clean_mid = str(mid).strip()
            if clean_mid and ph and MODEL_ID_RE.match(clean_mid):
                mapping[clean_mid] = ph

        cascade_cfgs = cascade_payload.get("clientModelConfigs") if isinstance(cascade_payload, dict) else None
        if isinstance(cascade_cfgs, list):
            for cfg in cascade_cfgs:
                if not isinstance(cfg, dict):
                    continue
                alias = cfg.get("modelOrAlias") if isinstance(cfg.get("modelOrAlias"), dict) else {}
                ph = str(alias.get("model") or "").strip()
                matched = by_placeholder.get(ph)
                if matched is not None and MODEL_ID_RE.match(matched[0]):
                    mapping[matched[0]] = ph
        return mapping

    @classmethod
    def resolve_ls_default_model_id(
        cls,
        avail_payload: dict[str, Any],
        cascade_payload: dict[str, Any],
        models: list[dict[str, str]] | None = None,
    ) -> str:
        """Resolves Antigravity's authoritative default model from defaultOverrideModelConfig / defaultAgentModelId."""
        avail_root = cls._extract_avail_root(avail_payload)
        raw_models = avail_root.get("models") if isinstance(avail_root.get("models"), dict) else {}
        by_placeholder = cls._build_placeholder_map(raw_models)
        valid_ids = {m["id"] for m in (models or []) if isinstance(m, dict) and m.get("id")}

        if isinstance(cascade_payload, dict):
            override = cascade_payload.get("defaultOverrideModelConfig")
            if isinstance(override, dict):
                alias = override.get("modelOrAlias") if isinstance(override.get("modelOrAlias"), dict) else {}
                raw_ref = str(alias.get("model") or override.get("model") or "").strip()
                if raw_ref:
                    resolved = by_placeholder[raw_ref][0] if raw_ref in by_placeholder else raw_ref
                    if MODEL_ID_RE.match(resolved) and (not valid_ids or resolved in valid_ids):
                        return resolved

        default_agent = str(avail_root.get("defaultAgentModelId") or "").strip()
        if default_agent:
            resolved_agent = by_placeholder[default_agent][0] if default_agent in by_placeholder else default_agent
            if MODEL_ID_RE.match(resolved_agent) and (not valid_ids or resolved_agent in valid_ids):
                return resolved_agent

        return ""

    @staticmethod
    def parse_quota_summary(payload: dict[str, Any]) -> list[dict[str, Any]]:
        resp_groups = (payload.get("response") or {}).get("groups") if isinstance(payload, dict) else None
        cmd_groups = ((payload.get("command") or {}).get("data") or {}).get("groups") if isinstance(payload, dict) else None
        raw_groups = resp_groups if isinstance(resp_groups, list) else cmd_groups
        if not isinstance(raw_groups, list):
            return []

        out: list[dict[str, Any]] = []
        for grp in raw_groups:
            if not isinstance(grp, dict):
                continue
            gname = str(grp.get("displayName") or grp.get("name") or "").strip()
            gdesc = str(grp.get("description") or "").strip()
            buckets = grp.get("buckets") if isinstance(grp.get("buckets"), list) else []

            five_h_pct: int | None = None
            weekly_pct: int | None = None
            five_h_desc = ""
            weekly_desc = ""

            for b in buckets:
                if not isinstance(b, dict):
                    continue
                win = str(b.get("window") or "").strip().lower()
                frac = b.get("remainingFraction")
                if frac is None:
                    frac = b.get("remaining_fraction")
                if not isinstance(frac, (int, float)) or isinstance(frac, bool):
                    continue
                pct = max(0, min(100, int(round(float(frac) * 100.0))))
                bdesc = str(b.get("description") or "").strip()
                if win == "5h":
                    five_h_pct = pct
                    five_h_desc = bdesc
                elif win == "weekly":
                    weekly_pct = pct
                    weekly_desc = bdesc

            out.append(
                {
                    "name": gname,
                    "description": gdesc,
                    "fiveHourPct": five_h_pct,
                    "weeklyPct": weekly_pct,
                    "fiveHourHint": five_h_desc,
                    "weeklyHint": weekly_desc,
                }
            )
        return out

    @staticmethod
    def match_quota_for_family(family: str, quota_groups: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not family or not quota_groups:
            return None
        fam_low = family.lower()
        for grp in quota_groups:
            desc_low = str(grp.get("description") or "").lower()
            if fam_low in desc_low:
                return {
                    "fiveHourPct": grp.get("fiveHourPct"),
                    "weeklyPct": grp.get("weeklyPct"),
                    "fiveHourHint": grp.get("fiveHourHint") or "",
                    "weeklyHint": grp.get("weeklyHint") or "",
                }
        first_token = fam_low.split()[0] if fam_low.split() else ""
        if first_token:
            for grp in quota_groups:
                name_low = str(grp.get("name") or "").lower()
                if first_token in name_low:
                    return {
                        "fiveHourPct": grp.get("fiveHourPct"),
                        "weeklyPct": grp.get("weeklyPct"),
                        "fiveHourHint": grp.get("fiveHourHint") or "",
                        "weeklyHint": grp.get("weeklyHint") or "",
                    }
        return None

    @classmethod
    def group_models_into_families(
        cls,
        models: list[dict[str, str]],
        effort_order: list[str] | None = None,
        quota_groups: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Groups flat `(id, label)` model entries into families sorted by effort tier,
        preserving explicitly hoisted per-family defaults while defaulting ascending
        lists (`Low -> Medium -> High`) to `High` and never to a 4th extreme tier (`XHigh`).
        """
        rank_map = {name.lower(): idx for idx, name in enumerate(effort_order or [])}
        order: list[str] = []
        grouped: dict[str, list[dict[str, str]]] = {}

        for item in models:
            fam = item.get("family") or item.get("label") or item["id"]
            if fam not in grouped:
                order.append(fam)
                grouped[fam] = []
            grouped[fam].append(
                {
                    "id": item["id"],
                    "variant": item.get("variant") or "",
                    "label": item["label"],
                }
            )

        out: list[dict[str, Any]] = []
        for fam in order:
            raw_variants = grouped[fam]
            if rank_map and all(v["variant"].lower() in rank_map for v in raw_variants):
                variants = sorted(raw_variants, key=lambda v: rank_map[v["variant"].lower()])
                raw_ranks = [rank_map[v["variant"].lower()] for v in raw_variants]
                if len(variants) > 1 and raw_ranks == sorted(raw_ranks):
                    default_id = variants[-2]["id"] if len(variants) >= 4 else variants[-1]["id"]
                elif len(variants) >= 4 and raw_variants[0]["id"] == variants[-1]["id"]:
                    default_id = variants[-2]["id"]
                else:
                    default_id = raw_variants[0]["id"]
            else:
                variants = raw_variants
                default_id = raw_variants[0]["id"]

            out.append(
                {
                    "family": fam,
                    "defaultId": default_id,
                    "variants": variants,
                    "quota": cls.match_quota_for_family(fam, quota_groups or []),
                }
            )
        return out
