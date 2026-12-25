"""docs/RESULTS.md and the README's results block, generated from results/ (never edited by hand)."""

from __future__ import annotations

from collections import Counter, defaultdict

from .figures import NAME, ORDER, label, phase_a_counts

CAUSE_VI = {
    "count: other match count": "Khớp nhưng khác số lần",
    "L0: rejected by the engine": "L0: engine từ chối luật",
    "L0: rejected by Chainsaw": "L0: Chainsaw từ chối luật (linter)",
    "L0: excluded by the mapping file": "L0: tiêu đề luật nằm trong danh sách loại trừ của tệp ánh xạ",
    "L0: not converted": "L0: bộ chuyển đổi không sinh bản cho Hayabusa",
    "L0: disabled by Hayabusa's rule configuration": "L0: cấu hình luật của Hayabusa tắt luật (exclude/noisy)",
    "L1: mapping precondition excludes the sample's events": "L1: điều kiện tiên quyết của tệp ánh xạ loại sự kiện của mẫu",
    "L1: converted only for other channels": "L1: chỉ được chuyển đổi cho kênh khác kênh của mẫu",
    "L2: field not in the mapping file": "L2: trường không có trong tệp ánh xạ",
    "L2: mapping points to a path absent from the event": "L2: tệp ánh xạ trỏ tới đường dẫn không có trong sự kiện",
    "L2: EVTX read as nested Event.System / Event.EventData": "L2: EVTX được đọc ở dạng lồng Event.EventData.*",
    "L2: the engine renames or remaps a JSON field": "L2: engine đổi tên hoặc ánh xạ lại trường JSON",
    "L2/L3: converted for the sample's channel, still silent": "L2/L3: đã chuyển đổi cho đúng kênh, vẫn im lặng",
    "L3: matching": "L3: so khớp",
    "L3: unexplained by loading, preconditions or mapping": "L3: không do nạp luật, điều kiện tiên quyết hay ánh xạ",
}


def _n(x) -> str:
    """An integer with Vietnamese thousands separators."""
    return f"{int(x):,}".replace(",", ".")


def _pct(x: float) -> str:
    return f"{x * 100:.1f}".replace(".", ",") + "%"


def table(header: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(out)


def phase_a(r: dict) -> str:
    reg = r["regression"]
    counts = phase_a_counts(r)
    keys = [k for k in ORDER if k in counts]
    errs = reg.get("rule_errors", {})
    rows = []
    for k in keys:
        c = counts[k]
        silent = sum(v for lay, v in c.items() if lay not in ("exact", "count"))
        rows.append([label(k), c["exact"], c["count"], silent, _n(len(errs.get(k, {})))])
    t = table(["Engine (chế độ)", "Khớp đúng", "Khớp, khác số lần", "Im lặng", "Luật bị từ chối / không nạp"],
              rows)
    causes = r["regression_misses"]
    crow = []
    for k in keys:
        for cause, n in (causes.get(k) or {}).items():
            crow.append([label(k), CAUSE_VI.get(cause, cause), n])
    t2 = table(["Engine (chế độ)", "Tầng: nguyên nhân", "Số ca"], crow)
    return (f"{_n(reg['rules'])} luật Windows của SigmaHQ, {reg['tests']} ca kiểm thử hồi quy trên "
            f"{reg['samples']} mẫu EVTX ({reg['records']} bản ghi). Mỗi ca nói luật R phải khớp mẫu S đúng k lần.\n\n"
            f"{t}\n\n**Nguyên nhân của mỗi ca lệch** (tầng đầu tiên giải thích được, theo dữ liệu của chính engine):\n\n"
            f"{t2}\n\n![Pha A](figures/fig1_regression.png)\n")


EXPOSURE = {  # feature -> (Vietnamese label, the engines whose divergence it can trigger, the cases that show it)
    "and/or without brackets": ("`and` và `or` cùng cấp, không ngoặc", "Chainsaw", "cond.precedence"),
    "not": ("có `not`", "Chainsaw (khi trường của bộ lọc vắng mặt)", "type.not-absent"),
    "of them": ("`1 of them` / `all of them`", "Hayabusa (luật nguyên bản)", "cond.1-of-them"),
    "of-pattern wildcard not at the end": ("mẫu `x of` có `*` không ở cuối", "Chainsaw, Hayabusa",
                                           "cond.of-wild-start"),
    "identifier starting with _": ("định danh bắt đầu bằng `_`", "Chainsaw, sigma-rust", "cond.them-underscore"),
    "keywords": ("keyword", "Chainsaw (từ chối), sigma-rust (chỉ khớp cả giá trị)", "kw.*"),
    "number value": ("giá trị số", "pySigma, sigma-rust, Chainsaw (sự kiện giữ số dạng chuỗi); rsigma",
                     "type.int-str, type.int-leading-zero"),
    "boolean value": ("giá trị boolean", "pySigma, sigma-rust, Chainsaw", "type.bool-*"),
    "field that EVTX stores as a boolean": ("trường EVTX kiểu Boolean (Initiated…)", "Chainsaw", "type.str-bool"),
    "field name with non-alphanumeric characters": ("tên trường có ký tự không phải chữ/số", "Zircolite, Hayabusa "
                                                    "(đầu vào JSON)", "pha A"),
}


def _cell(verdict: str, expected: str) -> str:
    if expected == "":
        return {"match": "khớp", "no-match": "không khớp", "error": "từ chối"}[verdict]
    if verdict == "error":
        return "từ chối"
    ok = (verdict == "match") == (expected == "true")
    return "đúng" if ok else "**SAI**"


def phase_b(r: dict, reproducers: str = "../reproducers") -> str:
    s = r["suite"]
    rows = r["suite_verdicts_rows"]
    engines = [c for c in rows[0] if c not in ("case", "group", "expected", "spec")]
    by = {row["case"]: row for row in rows}
    sc = s["score"]
    t1 = table(["Engine", "Đúng", "Sai", "Từ chối luật", "Ca mở: khớp / không khớp / từ chối"],
               [[NAME[e], sc[e].get("pass", 0), sc[e].get("fail", 0), sc[e].get("error", 0),
                 f"{sc[e].get('open:match', 0)} / {sc[e].get('open:no-match', 0)} / {sc[e].get('open:error', 0)}"]
                for e in engines])
    fails, rejects, opens = [], defaultdict(list), []
    for cid in s["divergent"]:
        row = by[cid]
        if row["expected"] == "":
            opens.append(cid)
            continue
        bad = [e for e in engines if row[e] != "error" and (row[e] == "match") != (row["expected"] == "true")]
        if bad:
            fails.append([f"[`{cid}`]({reproducers}/{cid}/)", row["spec"],
                          "khớp" if row["expected"] == "true" else "không khớp", ", ".join(NAME[b] for b in bad)])
        for e in engines:
            if row[e] == "error":
                rejects[e].append(f"`{cid}`")
    t2 = table(["Ca", "Đặc tả quyết định", "Đáp án", "Engine trả lời sai"], fails)
    t3 = table(["Engine", "Ca bị từ chối (luật không được nạp)"],
               [[NAME[e], ", ".join(v)] for e, v in rejects.items()])
    t4 = table(["Ca mở", "Lý do mở"] + [NAME[e] for e in engines],
               [[f"`{cid}`", by[cid]["spec"]] + [_cell(by[cid][e], "") for e in engines] for cid in opens])
    ctx = s.get("context_dependent") or []
    vi = {"match": "khớp", "no-match": "không khớp", "error": "từ chối"}
    ctx_txt = ("".join(f"- `{c}` trên {NAME[e]}: chạy chung cả bộ → {vi.get(a, a)}; chạy riêng một ca → "
                       f"{vi.get(b, b)}.\n" for c, e, a, b in ctx)
               or "- Không có.\n")
    ex = s.get("exposure") or {}
    t5 = table(["Đặc điểm của luật", "Số luật Windows của SigmaHQ", "Engine có thể lệch", "Ca minh hoạ"],
               [[EXPOSURE[k][0], _n(v), EXPOSURE[k][1], EXPOSURE[k][2]]
                for k, v in sorted((ex.get("rules_per_feature") or {}).items(), key=lambda kv: -kv[1]) if k in EXPOSURE])
    expo_txt = (f"\n**Mức phơi nhiễm** — số luật trong {_n(ex.get('windows_rules', 0))} luật Windows của SigmaHQ mà văn "
                f"bản luật có đặc điểm dẫn tới một khác biệt ở trên (điều kiện cần, không phải đủ):\n\n{t5}\n"
                if ex else "")
    return (f"{s['cases']} ca (mỗi ca một luật và một sự kiện), {s['decided']} ca có đáp án do đặc tả Sigma quyết "
            f"định, {s['cases'] - s['decided']} ca mở (đặc tả không nói rõ). Phán quyết chính lấy từ lần chạy riêng "
            f"từng ca.\n\n{t1}\n\n**Ca sai đặc tả** (ca tái hiện tối thiểu: thư mục `reproducers/`):\n\n{t2}\n\n"
            f"**Ca bị từ chối** (engine báo lỗi hoặc bỏ qua luật):\n\n{t3}\n\n"
            f"**Ca mở mà các engine trả lời khác nhau:**\n\n{t4}\n\n"
            f"**Phán quyết phụ thuộc ngữ cảnh** (đổi khi có sự kiện khác cùng tệp):\n\n{ctx_txt}{expo_txt}\n"
            "![Pha B](figures/fig2_conformance.png)\n")


def phase_c(r: dict) -> str:
    c = r["corpora"]
    ag = c["agreement"]
    keys = [k for k in ORDER if k in ag["engines"]]
    pe = ag["per_engine"]
    t1 = table(["Engine (chế độ)", "Cảnh báo", "Trong tham chiếu", "Thiếu", "Thừa", "Tranh chấp", "Độ phủ",
                "Luật kích hoạt"],
               [[label(k), _n(pe[k]["alerts"]), _n(pe[k]["in_reference"]), _n(pe[k]["missed_reference"]),
                 _n(pe[k]["extra"]), _n(pe[k]["contested"]), _pct(pe[k]["recall"] or 0), _n(pe[k]["rules_firing"])]
                for k in keys])
    lay = ["L0", "L1/L2", "L2", "L1-L3", "L3"]
    t2 = table(["Engine (chế độ)"] + [f"Luật lệch ({x})" for x in lay] + [f"Cảnh báo lệch ({x})" for x in lay],
               [[label(k)] + [_n(ag["rules_departing"].get(k, {}).get(x, 0)) for x in lay]
                + [_n(ag["alerts_departing"].get(k, {}).get(x, 0)) for x in lay] for k in keys])
    corp = ", ".join(f"{k}: {_n(v)}" for k, v in sorted(c["records_by_corpus"].items()))
    return (f"{_n(c['files'])} tệp EVTX khác nhau ({_n(c['duplicates'])} bản trùng SHA-256 đã bỏ), "
            f"{_n(c['records'])} bản ghi ({corp}); {_n(c['rules'])} luật Windows của SigmaHQ. "
            f"Tham chiếu là các cảnh báo mà pySigma (khung) và rsigma (khung), hai cài đặt độc lập, cùng báo: "
            f"{_n(ag['reference'])} cảnh báo trên {_n(ag['reference_rules'])} luật; {_n(ag['contested'])} cảnh báo "
            f"chỉ một trong hai báo được tách riêng (tranh chấp). Bỏ qua: {', '.join(c['skipped_engines'])} "
            "(pha A cho thấy chế độ này không khớp luật SigmaHQ trên EVTX).\n\n"
            f"{t1}\n\n**Lệch khỏi tham chiếu theo tầng** (L0: luật không được nạp; L1/L2: chế độ gốc lệch nhưng "
            "chế độ khung của cùng engine khớp tham chiếu; L2 ở chế độ khung: engine đổi tên hoặc ánh xạ lại một trường "
            "của sự kiện JSON mà luật dùng; L1-L3: chưa tách được vì chế độ khung không thấy trường đó; "
            "L3: chế độ khung cũng lệch):\n\n"
            f"{t2}\n\n![Pha C](figures/fig3_corpora.png)\n")


def results_md(r: dict) -> str:
    parts = ["# Kết quả\n", "> Tệp này do `sigconf report` sinh ra từ `results/`; đừng sửa tay.\n"]
    if "regression" in r:
        parts.append("## Pha A — ca kiểm thử hồi quy của SigmaHQ\n\n" + phase_a(r))
    if "suite" in r:
        parts.append("## Pha B — bộ ca sinh từ đặc tả\n\n" + phase_b(r))
    if "corpora" in r:
        parts.append("## Pha C — kho EVTX tấn công công khai\n\n" + phase_c(r))
    return "\n".join(parts)


def readme_block(r: dict) -> str:
    rows = []
    counts = phase_a_counts(r) if "regression" in r else {}
    ag = r["corpora"]["agreement"] if "corpora" in r else {}
    sc = r["suite"]["score"] if "suite" in r else {}
    tests = r["regression"]["tests"] if "regression" in r else 0
    for eng in ("pysigma", "rsigma", "sigma-rust", "zircolite", "chainsaw", "hayabusa"):
        a_nat = [k for k in (f"{eng}/native",) if k in counts]
        a_h = counts.get(f"{eng}/harness", Counter())
        b = sc.get(eng, {})
        cn = ag.get("per_engine", {}).get(f"{eng}/native", {})
        ch = ag.get("per_engine", {}).get(f"{eng}/harness", {})
        rows.append([NAME[eng],
                     f"{counts[a_nat[0]]['exact']}/{tests}" if a_nat else "—",
                     f"{a_h['exact']}/{tests}" if a_h else "—",
                     f"{b.get('pass', 0)} / {b.get('fail', 0)} / {b.get('error', 0)}" if b else "—",
                     _pct(cn["recall"]) if cn.get("recall") is not None else "—",
                     _pct(ch["recall"]) if ch.get("recall") is not None else "—"])
    t = table(["Engine", "A: hồi quy, gốc", "A: hồi quy, khung", "B: đúng / sai / từ chối",
               "C: độ phủ, gốc", "C: độ phủ, khung"], rows)
    return (f"{t}\n\nA: số ca kiểm thử hồi quy khớp đúng số lần. B: số ca có đáp án do đặc tả quyết định mà engine "
            "trả lời đúng, sai, hoặc từ chối nạp luật. C: phần cảnh báo tham chiếu mà engine cũng báo; tham chiếu là "
            "các cảnh báo mà pySigma và rsigma (khung) cùng báo, nên 100% của hai engine này là theo định nghĩa. "
            "—: engine không có chế độ đó (thư viện) hoặc chế độ bị bỏ qua ở pha C.")
