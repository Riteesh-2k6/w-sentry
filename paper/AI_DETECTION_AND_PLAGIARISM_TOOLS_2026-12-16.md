# Turnitin AI detection and Similarity, and free/open-source pre-check tools

Date: 2026-12-16. Purpose: understand what a publisher or institution might run on `paper/conference/conference_paper_draft.tex`, and what we can run ourselves.

Source-access caveat: Turnitin's help pages returned HTTP 403 to our fetcher. Turnitin's AI writing detection FAQ [1] (updated 2026-12-14) was then read in full in a browser on 2026-12-16, and claims taken from it are tagged **[Vendor, read in full]**. Other Turnitin statements come from search-engine extracts and are tagged **[extract only]**; re-open those pages before quoting a number. Repo licenses and dates were read directly from the GitHub and Hugging Face APIs on 2026-12-16.

Labels: **[Vendor]** = Turnitin's own claim, not independently verified. **[Independent]** = peer-reviewed or preprint study. **[Repo]** = read from the project repository.

## 1. TL;DR

- Turnitin's AI detector is a proprietary, transformer-based classifier trained on Turnitin's own academic corpus. Turnitin says it is not hand-coded on "perplexity" or "burstiness" [1]. Since an October 2026 update, it scores each prose sentence from 0 to 1 in the context of the text around it, labels sentences above a threshold as AI, and reports the percentage of evaluated sentences that are labelled AI [1]. Lists, headers, references, tables, formulas and code are dropped before scoring [1].
- **[Vendor]** Turnitin claims a document false-positive rate under 1% for documents with over 20% AI writing. It says it checks this on 700,000 pre-ChatGPT papers before each release [1]. It claims about 4% at sentence level [18]. It needs 300+ words of prose, caps at 30,000 words, and shows an asterisk instead of a number for 1-19% "to avoid potential incidence of false positives" [1].
- **[Independent]** Weber-Wulff et al. found the tools they tested (Turnitin included) neither accurate nor reliable, biased toward calling text human, and worse after obfuscation [5]. Liang et al. showed perplexity-based detectors flag non-native English writing as AI (61% of TOEFL essays across the detectors they tested; Turnitin was not among them) [6]. Turnitin published its own study claiming no significant bias against English-language learners [7]; treat it as a vendor claim.
- Turnitin Similarity (student product) and iThenticate (publisher product) are separate products from the AI detector; the AI score and the similarity score are independent numbers [1][8].
- Conference publishers usually run **iThenticate via Crossref Similarity Check**, not student Turnitin. IEEE and Springer Nature document using it; ACM documents it for investigating claims and some conferences use it routinely [9][10][11][12][13].
- Similarity matching is text overlap against a repository (web, journals, publisher-contributed full text, previously submitted papers). It does not find paraphrased text [11] and a high score is not a plagiarism verdict.
- No FOSS tool has Turnitin's repository. Locally you can only compare against documents you supply. For the AI side, the practical FOSS picks are Fast-DetectGPT and Binoculars; both need a GPU for sensible speed and both give a probability-like score, not proof.
- For a 6-page technical paper the likely outcome of any detector is noisy. Run them to know what a reviewer might see, not to certify the paper.

## 2. How Turnitin AI writing detection works

### 2.1 Mechanism (what is documented)

- **Scoring [Vendor, read in full].** In October 2026 Turnitin changed the English model's architecture to handle transitions between human and AI text better. Each sentence gets a 0-1 score based on the sentence and the text around it. Sentences above a threshold are labelled AI, and the document score is the percentage of evaluated sentences above it [1]. For documents of only a few hundred words, Turnitin says the prediction runs on a single segment and is mostly all-or-nothing [1]. Older descriptions of overlapping 5-10-sentence segments [2][14] come from extracts and may predate the October 2026 change.
- **Model type [Vendor, read in full].** A transformer-based deep-learning model with Turnitin's own modifications, trained on its in-house academic corpus. It is said to include second-language writers and less common subjects to reduce bias [1]. Turnitin says the model learns word-probability patterns rather than being programmed on perplexity or burstiness, and that single predictions may not be explainable feature by feature [1]. Training data, exact architecture and thresholds are not published.
- **What the percentage means [Vendor, read in full].** It is the share of qualifying prose sentences predicted to be AI-generated, or AI-generated and then paraphrased or bypassed. It is not a share of the whole submission, and not a probability that the document is AI [1]. It is independent of the Similarity score [1]. Turnitin trades recall for a low false-positive rate: its own example is that a 50% score could mean up to 65% AI text [1].
- **AI paraphrasing / "bypasser" (humanizer) detection [Vendor, read in full].** This runs automatically when AI detection is enabled, is English-only, and is counted in the overall AI percentage [1]. Turnitin will not name the paraphrasers it detects [1]. Extracts say a sentence flagged as AI goes to a second model that scores paraphrasing [14][15][16][17]; the FAQ does not describe that pipeline.
- **Models covered [Vendor, read in full].** The FAQ lists the LLMs the English model is claimed to detect, including the GPT-4o and GPT-5.x families, Claude 3 to 4.6, Gemini 1.0 to 3.1, DeepSeek V3.2, Grok 4.1, Llama 3.3/4 and Mistral Large 3 [1].

### 2.2 Limits and display rules ([Vendor, read in full] unless marked)

| Item | What Turnitin says | Source |
|---|---|---|
| Minimum length | 300 words in evaluated prose sentences | [1] |
| Maximum length / size | 30,000 words; file under 100 MB | [1] |
| File types | .docx, .pdf, .txt, .rtf | [1] |
| What is scored | Long-form prose sentences only. Lists, bullet points, headers, references, data tables, formulas and code are removed and do not count toward the percentage | [1] |
| Languages | English, Spanish, Japanese, Arabic, Dutch, German, Turkish, French, Greek. Paraphrase/bypasser detection is English-only | [1] |
| 1-19% | No score or highlights; shown as an asterisk (*%) to avoid false positives | [1] |
| Document false positives | Under 1% for documents with over 20% AI writing, checked on 700,000 pre-ChatGPT papers before each release | [1] |
| Known false-positive triggers | Text with little structural variation, text that repeats itself, and text paraphrased without new ideas | [1] |
| Sentence false positives | About 4%; Turnitin says over half sit next to sentences that really are AI-flagged [extract only] | [18] |
| Intended use | Not the sole basis for action; Turnitin makes no misconduct determination | [1] |
| Who sees it | Instructors and admins only, not the submitting student | [1] |

In iThenticate 2.0 (the publisher product), AI writing detection is a paid add-on [1]. A venue's report therefore carries an AI score only if the publisher bought that add-on and turned it on, and no publisher page we read says whether it has [19].

### 2.3 What independent studies found

- **Weber-Wulff et al. 2023 [Independent].** 12 public tools plus Turnitin and PlagiarismCheck, tested on human vs ChatGPT text. Conclusion: neither accurate nor reliable; tools lean toward labelling text human; obfuscation (e.g. editing, paraphrasing) makes them noticeably worse [5][20]. This tested Turnitin's 2023 version, before the paraphrase detector.
- **Liang et al. 2023 (Patterns) [Independent].** Seven GPT detectors misclassified over half of TOEFL essays by non-native writers as AI (61.22% average), while near-perfect on US eighth-grade essays; the authors attribute it to reliance on perplexity and caution against use in evaluative settings. Turnitin was not one of the detectors [6][21]. So this does not directly measure Turnitin; it shows the bias risk of the method family.
- **Turnitin's own bias study [Vendor].** Reports no statistically significant bias against English-language learners for its detector [7]. Not independently reproduced as far as we found.
- **Newer academic comparisons (2026) [Independent, secondary summary only].** Search extracts of two 2026 papers report mixed Turnitin results (one: accuracy 0.61 versus 0.69 for a competitor; another: all 15 raw LLM essays flagged, but AI-edited text less reliably) [22][23]. We did not read these papers; verify before citing.

## 3. How Turnitin Similarity works

### 3.1 Student/instructor Turnitin (Feedback Studio / Similarity Report)

- **What it matches against [Vendor, extract only].** Current and archived web pages, previously submitted student papers (the repository), and a large set of periodicals, journals and publications; instructors can choose which databases to search [24][25].
- **How matching works.** Turnitin does not publish its algorithm. Public help says only that matches are text-overlap based and shown as highlighted, source-linked passages with a minimum match size [24][25]. Anything more specific (fingerprinting, n-gram length, ranking) is **not publicly documented**.
- **Score.** The Similarity Score is the percentage of the document's words that match one or more sources; it is not a plagiarism measure. Turnitin's own help says matches may be quotes or properly cited material [24][25][26].
- **Exclusions.** Quoted text, bibliography (auto-detected for English papers), in-text citation filter in the new report, individual sources, and a small-match threshold (default reported as 8 words in one extract; instructors can raise it) [24][25][26]. The newer report classifies matches as Missing Quotations / Missing Citation / Cited and Quoted / Not Cited or Quoted [25].

### 3.2 iThenticate and Crossref Similarity Check

- **What it is.** Crossref Similarity Check is a Crossref member service that gives publishers access to iThenticate, Turnitin's text-comparison software, at reduced rates. Editors upload a manuscript and get a Similarity Report with a score and highlighted matches, and make their own judgement [27][28].
- **Database.** Web content plus published scholarly content; members contribute their full text in return. Crossref's page says more than 200 million full-text scholarly items; Turnitin's help page quotes a different, older-looking figure, so treat counts as time-sensitive [27][29].
- **Who can use it.** Crossref members that publish DOI content and expose full-text URLs. Fee: 20% of the annual Crossref membership fee plus per-document fees, first 100 documents free [27].
- **Privacy.** A Crossref extract states doc-to-doc comparisons stay private and are not indexed [28]. Check whether a given venue's submissions are added to the shared index; not confirmed from the pages we could read.
- **AI detection.** Crossref's Similarity Check page does not mention AI detection [27]. Turnitin shows an AI writing report in iThenticate 2.0's Similarity Report view [19], but only as a paid add-on [1], so Crossref members do not get it by default.
- **Limitations stated by Springer Nature.** The tool compares text only; it cannot compare figures or tables, cannot compare across languages, and cannot find paraphrased text; rough guidance: 1-5% no concern, over 10% quick screen, over 20% careful check [11].

### 3.3 Which of the three do publishers document using?

| Publisher | Uses iThenticate / Similarity Check? | Evidence |
|---|---|---|
| IEEE | Yes. Journals and many conferences state submissions are screened with CrossCheck / iThenticate. We found per-journal and per-conference pages, not a single current IEEE-wide policy page; the 30% threshold seen on one blog is a third-party claim and unverified | [9][30] |
| Springer Nature | Yes. Documented use of Crossref Similarity Check (iThenticate) and integration in its submission system with flagging for editor review. No proceedings-specific policy found | [11][12] |
| ACM | Partly. ACM's claims-investigation process uses Crossref Similarity Check; some ACM conferences run it routinely. No blanket "every submission" policy found | [13][31] |

Student Turnitin (the Similarity report with the student repository) is not documented as what these publishers run. Conference chairs may use their institution's licence, so the exact product is the venue's choice; check the call for papers.

## 4. FOSS alternatives

There is no open tool with Turnitin's proprietary repository (student papers, publisher full texts). A local similarity check only compares against documents you supply or web results you fetch through an official search API. That also matches this project's rule of no unauthenticated scraping.

### 4.1 AI-text detectors

All are research tools. Scores are model-relative and domain-sensitive; none are validated for formal technical prose.

| Name | Method | License [Repo] | Needs to run | Maintained? (last commit / release) | Link |
|---|---|---|---|---|---|
| Fast-DetectGPT | Zero-shot, conditional probability curvature using two LMs | MIT | Authors tested on a single A100 80 GB; default pair Falcon-7B/Falcon-7B-Instruct, README says Llama3-8B models do better; GPT-Neo-2.7B is a lighter option with weaker results. Practical use wants a GPU (roughly 16 GB+ for 7B in fp16; our estimate, not stated) | Last commit 2026-02-07 | https://github.com/baoguangsheng/fast-detect-gpt [32][33] |
| Binoculars | Zero-shot, ratio of perplexity to cross-perplexity between two 7B LMs (Falcon-7B and Falcon-7B-Instruct) | BSD-3-Clause | README requires two 7B models; VRAM not stated (our estimate: about 30 GB fp16 for both, or 8-bit/4-bit on a smaller GPU; unverified) | Last commit 2024-05-14 | https://github.com/ahans30/Binoculars [34][35] |
| DetectGPT | Zero-shot, perturbation curvature using T5 mask filling | MIT | Many model forward passes per text; GPU practical | Last commit 2023-03-04 (superseded by Fast-DetectGPT) | https://github.com/eric-mitchell/detect-gpt [36] |
| Ghostbuster | Feature search over token probabilities from weaker LMs, then a classifier | Repo reports "Other"; the LICENSE file is Creative Commons Attribution 3.0 (odd choice for code; check before use) | **Sends your text to the OpenAI API** (README privacy note), so needs an API key and is not suitable for an unpublished paper | Last commit 2024-05-27 | https://github.com/vivek3141/ghostbuster [37][38] |
| GLTR | Visualises per-token rank under GPT-2 (human-in-the-loop, not a score) | Apache-2.0 | CPU workable with GPT-2 small; local web server | Last commit 2024-01-18 | https://github.com/HendrikStrobelt/detecting-fake-text [39] |
| RoBERTa OpenAI detector (base/large) | Fine-tuned RoBERTa classifier trained on GPT-2 output | MIT (model card, Hugging Face) | Base about 125M params, large about 356M; CPU is fine | Model repos last modified 2024-02 (base) and 2024-04 (large); trained on GPT-2 text, so weak against modern LLMs | https://huggingface.co/openai-community/roberta-base-openai-detector [40] |

Papers: Fast-DetectGPT [32], Binoculars [34], DetectGPT [36], Ghostbuster [37], GLTR [39] (the cited arXiv or repo pages). We did not independently benchmark any of them.

### 4.2 Text-similarity / plagiarism tools

| Name | Method | License | Needs to run | Maintained? | Link |
|---|---|---|---|---|---|
| WCopyfind / Copyfind | Phrase matching between documents you supply; no web search | GPL (per author site) | Windows exe, no install, CPU | Version 5.0.0 announced 2026-02-25 | https://plagiarism.bloomfieldmedia.com/software/wcopyfind/ [41] |
| R `textreuse` | Shingling/minhash, local alignment (Smith-Waterman) over a text corpus | MIT + file LICENSE (DESCRIPTION; GitHub shows NOASSERTION) | R, CPU | v1.0.2, 2026-07-24 | https://github.com/ropensci/textreuse [42] |
| JPlag | Token-based **source code** similarity (languages with parsers; not prose) | GPL-3.0 | Java, CPU | v6.3.0 (2025-12-11); commits current | https://github.com/jplag/JPlag [43] |
| Dolos | Source-code similarity (tree-sitter fingerprinting), not prose | MIT | Node, CPU | v2.10.0 (2026-10-19) | https://github.com/dodona-edu/dolos [44] |
| Sherlock (Warwick) | Source-code similarity; no confirmed open licence or official public repo found | Not confirmed | n/a | Not confirmed | https://warwick.ac.uk/fac/sci/dcs/research/ias/software/sherlock [45] |
| MOSS (Stanford) | Code similarity **free service, not open source**; you upload to a remote server | Proprietary service | Needs registration and sends code remotely | Not assessed | not fetched; do not use for an unpublished paper |

JPlag, Dolos, Sherlock and MOSS target code, not prose. Only WCopyfind and `textreuse` help with a paper, and only against files you give them (for example your own earlier papers, a thesis, a project report, or papers you downloaded to compare). For web overlap you would need a search API (SerpApi, Google Cloud Vision; the project's ethics rule allows official APIs only) or a manual search of distinctive sentences.

## 5. Practical recommendation for pre-checking our draft (Windows laptop)

### 5.1 What to run

1. **Similarity: WCopyfind (or `textreuse` if R is already installed).** Put the plain-text draft and any prior text of ours (earlier drafts, the project README, thesis or report text, any earlier paper) in a folder and compare. Purpose: find accidental self-overlap, since publishers flag self-plagiarism. It cannot tell us what iThenticate will show against the published literature.
2. **AI-text: Fast-DetectGPT (preferred) or Binoculars.** Both are local, so the unpublished text stays on our machine. They need a GPU with enough VRAM; without one, a small model pair (for example GPT-Neo-2.7B in Fast-DetectGPT) is the realistic option but a weak signal. If no GPU: GLTR (CPU, GPT-2 small) as a visual look at which passages are highly predictable, or the RoBERTa detector (CPU) while remembering it was trained on GPT-2 output and is outdated. Skip Ghostbuster (sends text to OpenAI) and DetectGPT (slow, superseded).

### 5.2 What the output can and cannot tell us

- Can tell us: which passages are statistically predictable to a language model, and where we overlap with documents we already hold.
- Cannot tell us: what Turnitin or iThenticate would report. Their models, thresholds and repositories are proprietary; the open detectors use different methods and give different numbers [5].
- Detector scores are not proof of authorship either way. Formal, templated technical prose (definitions, methods, equations in words) is low-perplexity by nature, so false positives on such text are plausible; independent work shows the bias risk for non-native writers with perplexity methods [6]. We did not find a primary-source study measuring false positives on short technical conference papers specifically.
- Turnitin itself does not report scores from 1% to 19% [1], so a low score from any detector is weak ground for a conclusion. Turnitin drops headers, lists, references, tables, formulas and code before scoring [1]; strip the same from our text so the local tools score what Turnitin would. The false-positive triggers Turnitin names (little structural variation, repetitive text) [1] are common in methods sections, so check those passages first.
- Useful and honest use: if a passage is flagged, check whether it is genuinely ours, whether it is boilerplate we could state more specifically (our own numbers, dataset, setup), and keep drafts and notes as evidence of authorship. This is quality control, not a recipe for getting past a detector, and we do not advise on evading detectors.

### 5.3 Strip LaTeX to plain text first

- **Pandoc.** `pandoc -f latex -t plain conference_paper_draft.tex -o draft.txt` converts the LaTeX to plain text; the manual documents the LaTeX reader and the `plain` writer [46]. Pandoc is GPL-2.0 and actively developed (GitHub API, 2026-12-15) [47]. It may drop or mangle custom macros; open the output and fix.
- **detex / OpenDetex.** `detex conference_paper_draft.tex > draft.txt` strips commands and math; OpenDetex is the maintained fork [48]. Simpler, but it leaves citation keys and may keep fragments.
- Either way: remove the bibliography, equation fragments, table cell dumps and figure captions you do not want scored; keep the body prose (abstract through conclusion) as the test input, and keep the same text file for both tools.
- Implemented in `paper/conference/precheck.py`: `prose` (the pandoc extraction above, keeping body paragraphs only), `overlap` (8-word runs against files you give it) and `ai` (Fast-DetectGPT, white-box GPT-Neo-2.7B, with the authors' calibration). It builds the prose in memory, so no derived text file needs managing.

## 6. Sources

1. Turnitin, AI writing detection capabilities FAQs (updated 2026-12-14; read in full in a browser on 2026-12-16): https://guides.turnitin.com/hc/en-us/articles/28477544839821-Turnitin-s-AI-writing-detection-capabilities-FAQs
2. Turnitin, AI writing detection model (403; via extract): https://guides.turnitin.com/hc/en-us/articles/28294949544717-AI-writing-detection-model
3. Turnitin product updates (403; via extract): https://guides.turnitin.com/hc/en-us/articles/29645383597965-Turnitin-product-updates
4. Turnitin blog, Understanding false positives within our AI writing detection capabilities (403; via extract): https://www.turnitin.com/blog/understanding-false-positives-within-our-ai-writing-detection-capabilities
5. Weber-Wulff et al., Testing of detection tools for AI-generated text, arXiv 2306.15666: https://arxiv.org/abs/2306.15666
6. Liang et al., GPT detectors are biased against non-native English writers, arXiv 2304.02819: https://arxiv.org/abs/2304.02819
7. Turnitin, new research on AI detector and English-language learners (403-class site; via extract): https://in.turnitin.com/blog/new-research-turnitin-s-ai-detector-shows-no-statistically-significant-bias-against-english-language-learners
8. Turnitin, What is AI writing detection? (via extract): https://turnitin.com/integrity-matters/integrity-matters-detail_14788
9. Crossref / publishers: IEEE Electron Devices Society information for authors (CrossCheck): https://eds.ieee.org/publications/transactions-on-electron-devices/information-for-authors
10. IEEE conference example (IROS 2013 instructions, iThenticate/CrossCheck): https://ewh.ieee.org/soc/ras/conf/financiallycosponsored/IROS/2013/www.iros2013.org/instructions.html
11. Springer Nature, Similarity Check guide for editors: https://media.springernature.com/full/springer-cms/rest/v1/content/16185086/data/v3
12. Springer Nature, Research integrity (Snapp): https://www.springernature.com/gp/snapp/editing/research-integrity
13. ACM, Submitting and investigating claims: https://www.acm.org/publications/policies/investigating-allegations
14. Turnitin, AI writing detection capabilities: https://guides.turnitin.com/hc/en-us/articles/28477544839821-Turnitin-s-AI-writing-detection-capabilities
15. Turnitin, AI paraphrasing detection blog (403; via extract): https://turnitin.com/blog/ai-paraphrasing-detection-strengthening-the-integrity-of-academic-writing
16. Turnitin press, new AI paraphrasing detection feature: https://turnitin.com/press/turnitin-new-ai-paraphrasing-detection-feature
17. Turnitin, What are AI bypassers: https://www.turnitin.ca/blog/what-are-ai-bypassers-why-should-educators-care
18. Turnitin, AI writing detection update from the Chief Product Officer: https://www.turnitin.com/blog/ai-writing-detection-update-from-turnitins-chief-product-officer
19. iThenticate guides, AI writing detection in the Similarity Report: https://guides.ithenticate.com/hc/en-us/articles/27835303398541-AI-writing-detection-in-the-new-enhanced-Similarity-Report-view
20. Weber-Wulff et al., Int. J. Educational Integrity 19:26 (open-access PDF): https://eprints.whiterose.ac.uk/207396/1/s40979-023-00146-z.pdf
21. Liang et al., Patterns (PMC copy): https://pmc.ncbi.nlm.nih.gov/articles/PMC10382961/
22. 2026 comparison study (Springer; extract only, not read): https://link.springer.com/article/10.1007/s40979-026-00213-1
23. 2026 study (Springer; extract only, not read): https://link.springer.com/article/10.1007/s10639-026-14049-2
24. Turnitin, Understanding the similarity score: https://guides.turnitin.com/hc/en-us/articles/23435833938701-Understanding-the-similarity-score
25. Turnitin, How exclusion filters refine the Similarity Report: https://guides.turnitin.com/hc/en-us/articles/23539146689549-How-exclusion-filters-refine-the-Similarity-Report
26. Turnitin, Managing filters and exclusions: https://guides.turnitin.com/hc/en-us/articles/23476785544973-Managing-filters-and-exclusions-in-the-Similarity-Report
27. Crossref, Similarity Check documentation (read in full): https://www.crossref.org/documentation/similarity-check/
28. Crossref, About Similarity Check PDF: https://www.production.crossref.org/pdfs/about-similarity-check-0626-english.pdf
29. Turnitin help, Crossref Similarity Check: https://help.turnitin.com/crossref-similarity-check/v2.htm
30. Crossref, Similarity Check category (CrossCheck renamed): https://crossref.org/categories/similarity-check
31. ACM, Ethics and Plagiarism Update: https://acm.org/publications/policies/ethics-and-plagiarism-update
32. Fast-DetectGPT repo (license, README, commits via GitHub API): https://github.com/baoguangsheng/fast-detect-gpt
33. Fast-DetectGPT paper: https://arxiv.org/abs/2310.05130
34. Binoculars repo (license, README, commits via GitHub API): https://github.com/ahans30/Binoculars
35. Binoculars paper: https://arxiv.org/abs/2401.12070
36. DetectGPT repo and paper: https://github.com/eric-mitchell/detect-gpt ; https://arxiv.org/abs/2301.11305
37. Ghostbuster paper: https://arxiv.org/abs/2305.15047
38. Ghostbuster repo (LICENSE file, README privacy note): https://github.com/vivek3141/ghostbuster
39. GLTR repo (Apache-2.0): https://github.com/HendrikStrobelt/detecting-fake-text
40. Hugging Face, roberta-base-openai-detector (and the -large model, via HF API): https://huggingface.co/openai-community/roberta-base-openai-detector
41. WCopyfind site (read in full): https://plagiarism.bloomfieldmedia.com/software/wcopyfind/
42. textreuse repo (DESCRIPTION, LICENSE): https://github.com/ropensci/textreuse
43. JPlag repo: https://github.com/jplag/JPlag
44. Dolos repo: https://github.com/dodona-edu/dolos
45. Warwick, Sherlock page: https://warwick.ac.uk/fac/sci/dcs/research/ias/software/sherlock
46. Pandoc manual: https://pandoc.org/MANUAL.html
47. Pandoc repo: https://github.com/jgm/pandoc
48. OpenDetex repo: https://github.com/pkubowicz/opendetex

## Could not verify from a primary source

- Turnitin pages other than the FAQ [1] (all 403 to the fetcher); claims tagged [extract only] still need re-reading in a browser. Resolved from [1]: maximum length (30,000 words), file types, languages, and model type (transformer-based).
- Turnitin's exact architecture, training data and thresholds (not public); its similarity matching algorithm (not public).
- Whether IEEE, ACM or Springer license and enable the iThenticate AI add-on for conference submissions; IEEE-wide current policy page; ACM blanket screening.
- VRAM figures for Binoculars and 7B-model Fast-DetectGPT (our estimates); Ghostbuster licence intent; Warwick Sherlock licence; MOSS terms (not fetched).
- Pandoc, OpenDetex and DetectGPT arXiv IDs were cited from memory of the project pages; confirm the links open.
