"""Local pre-submission checks for conference_paper_draft.tex.

  python precheck.py prose                  print the prose a detector should score
  python precheck.py overlap SRC [SRC ...]  8+ word runs shared with SRC files or folders
  python precheck.py ai [PROSE.txt]         Fast-DetectGPT score per paragraph (needs torch + transformers,
                                            e.g. C:\\ProgramData\\anaconda3\\python.exe; first run downloads 10.7 GB)
  python precheck.py test                   self-check

See ../AI_DETECTION_AND_PLAGIARISM_TOOLS_2026-12-16.md for what these can and cannot tell you.
"""
import json
import re
import subprocess
import sys
from pathlib import Path
from statistics import NormalDist

TEX = Path(__file__).with_name("conference_paper_draft.tex")
MIN_RUN = 8  # words; the small-match size Turnitin reportedly defaults to


def run(cmd, text):
    return subprocess.run(cmd, input=text, capture_output=True, text=True,
                          encoding="utf-8", check=True).stdout


def drop_math_and_cites(x):
    if isinstance(x, list):
        return [drop_math_and_cites(i) for i in x
                if not (isinstance(i, dict) and i.get("t") in ("Math", "Cite"))]
    if isinstance(x, dict):
        return {k: drop_math_and_cites(v) for k, v in x.items()}
    return x


def prose(tex=TEX):
    """Body paragraphs only. Like Turnitin, drops headers, lists, tables, figures, formulas, references."""
    t = Path(tex).read_text(encoding="utf-8")
    # The author block's \linebreakand macro breaks pandoc, so parse from the abstract to the bibliography.
    body = t[t.index(r"\begin{abstract}"):t.index(r"\begin{thebibliography}")]
    body = body.replace(r"\begin{abstract}", "").replace(r"\end{abstract}", "\n\n")  # else pandoc moves it to metadata
    ast = json.loads(run(["pandoc", "-f", "latex", "-t", "json"], body))
    ast["blocks"] = drop_math_and_cites([b for b in ast["blocks"] if b["t"] == "Para"])
    text = run(["pandoc", "-f", "json", "-t", "plain", "--wrap=none"], json.dumps(ast))
    text = re.sub(r"\[\w+:[^\]]*\]", "1", text)  # unresolved \ref{tab:x} -> "Table 1"; the number is a stand-in
    return re.sub(r" +([,.;:)])", r"\1", re.sub(r"\( *\)|\[ *\]", "", text))  # tidy holes left by removed cites


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def shared_runs(draft, source, n=MIN_RUN):
    """[start, end) word spans of draft that sit in runs of >= n words also found in source."""
    grams = {tuple(source[i:i + n]) for i in range(len(source) - n + 1)}
    spans = []
    for i in range(len(draft) - n + 1):
        if tuple(draft[i:i + n]) in grams:
            if spans and i < spans[-1][1]:
                spans[-1][1] = i + n
            else:
                spans.append([i, i + n])
    return spans


def overlap(sources):
    draft = words(prose())
    print(f"draft prose: {len(draft)} words; runs of {MIN_RUN}+ words shared with each source\n")
    files = [f for s in map(Path, sources) for f in (sorted(s.rglob("*")) if s.is_dir() else [s]) if f.is_file()]
    for f in files:
        if f.suffix.lower() not in (".txt", ".md", ".tex", ".html"):
            print(f"skip {f} (convert {f.suffix} to .txt first)")
            continue
        spans = shared_runs(draft, words(f.read_text(encoding="utf-8", errors="ignore")))
        hit = sum(b - a for a, b in spans)
        print(f"{100 * hit / len(draft):5.1f}%  {hit:5d} words  {len(spans):3d} runs  {f}")
        for a, b in sorted(spans, key=lambda s: s[0] - s[1])[:5]:  # longest five
            print(f"        {b - a:3d}w  {' '.join(draft[a:b])[:160]}")


# Fast-DetectGPT (Bao et al., ICLR 2024, MIT licence), white-box: GPT-Neo-2.7B samples and scores.
# Normal fits for human (0) and AI (1) criteria are the authors' own, from scripts/local_infer.py
# for gpt-neo-2.7B_gpt-neo-2.7B (dev-set accuracy 0.82). Calibrated on their data, not on technical papers.
DETECTOR = "EleutherAI/gpt-neo-2.7B"
HUMAN, MACHINE = NormalDist(-0.2489, 0.9968), NormalDist(1.8983, 1.9935)


def criterion_sums(model, tok, text):
    """Upstream get_sampling_discrepancy_analytic with logits_ref == logits_score, kept as three sums
    so paragraphs add up to a whole-document criterion: (ll - mean) / sqrt(var)."""
    import torch
    ids = tok(text, return_tensors="pt").input_ids[:, :2048].to(model.device)  # GPT-Neo context
    with torch.no_grad():
        lp = torch.log_softmax(model(ids).logits[:, :-1].float(), -1)
    p, labels = lp.exp(), ids[:, 1:].unsqueeze(-1)
    mean = (p * lp).sum(-1)
    var = (p * lp.square()).sum(-1) - mean.square()
    return lp.gather(-1, labels).sum().item(), mean.sum().item(), var.sum().item(), labels.size(1)


def p_machine(ll, mean, var):
    crit = (ll - mean) / var ** 0.5
    if crit < HUMAN.mean:  # the wider AI curve also wins far left (upstream notes this); that text is less predictable than typical human text
        return crit, 0.0
    return crit, MACHINE.pdf(crit) / (HUMAN.pdf(crit) + MACHINE.pdf(crit))


def ai(prose_file=None):
    """prose_file: output of `precheck.py prose`, for a machine without pandoc."""
    text = Path(prose_file).read_text(encoding="utf-8") if prose_file else prose()
    import numpy  # noqa: F401  load numpy's OpenMP first: Anaconda + pip torch otherwise load two copies and abort
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    # fp16 weights are 5.3 GB: a 12 GB card (desktop RTX 3060) fits, a 6 GB laptop card does not, so use the CPU in fp32.
    gpu = torch.cuda.is_available() and torch.cuda.get_device_properties(0).total_memory > 8e9
    tok = AutoTokenizer.from_pretrained(DETECTOR)
    model = AutoModelForCausalLM.from_pretrained(DETECTOR, use_safetensors=True,
                                                 dtype=torch.float16 if gpu else torch.float32)
    model = model.to("cuda" if gpu else "cpu").eval()
    print(f"scoring on {torch.cuda.get_device_name(0) if gpu else 'CPU'}")
    total = [0.0, 0.0, 0.0]
    print("P(AI)   crit  tokens  paragraph")
    for para in filter(str.strip, text.split("\n\n")):
        *s, n = criterion_sums(model, tok, para)
        total = [a + b for a, b in zip(total, s)]
        crit, p = p_machine(*s)
        print(f"{p:5.0%}  {crit:5.2f}  {n:6d}  {para[:70]}", flush=True)
    crit, p = p_machine(*total)
    print(f"\nwhole draft: criterion {crit:.2f}, P(AI) {p:.0%} (paragraphs under ~150 tokens are noisy)")


def test():
    assert p_machine(-6, 0, 1)[1] == 0 and p_machine(0, 0, 1)[1] < 0.5 and p_machine(4, 0, 1)[1] > 0.8
    d = words("the model was trained on three public datasets and evaluated on a fourth one today")
    assert shared_runs(d, words("we say the model was trained on three public datasets and then stop")) == [[0, 9]]
    assert shared_runs(d, words("nothing in common here at all with that sentence ok")) == []
    assert shared_runs(d, d) == [[0, len(d)]]
    p = prose()
    assert "W-SENTRY" in p and r"\cite" not in p and "tab:" not in p and "thebibliography" not in p, p[:300]
    print("ok")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Windows otherwise writes cp1252 when redirected
    cmd, *args = sys.argv[1:] or ["prose"]
    {"prose": lambda: print(prose()), "overlap": lambda: overlap(args), "ai": lambda: ai(*args), "test": test}[cmd]()
