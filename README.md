# Surgery 2 Interactive Q-Bank

**Prepared by Dr. Nazmi Mostafa**

A hardened, self-hosted static interactive surgical question bank containing **698 MCQs** (`407` previous-exam, `291` practice) and **88 structured Written Essay questions** (`81` previous-exam, `7` mock) across **8 chapters** matching the official Surgery 2 curriculum.

## Features
- **MCQs (`698`):** Mechanism-based explanations, distractor rationales, **10 theme-aware inline SVG diagrams** (`79` linked MCQs), and **15 embedded high-yield teaching figures** (`17` illustrated MCQs, click to zoom).
- **Written Essays (`88`, from `Surgery_Prev_Exams.pdf`):** Built directly into every chapter via an **MCQs / Written Essays** tab switcher plus a cross-chapter **Written Essays** hub launcher — featuring **Active Recall Cards** (optional scratchpad, Space-to-reveal structured model answer, 1–3 self-rating saved locally, personal notes & flags) and a **Rapid Revision Sheet**.
- **Study Tools:** Cross-Chapter Final Mock Exam with countdown timer, Global Wrong & Flagged Banks, Weakest Topics leaderboard, Hybrid MCQ + Essay Instant Search (`/` or `Ctrl+K`), UWorld-style Option Strike-Through, Diagrams Gallery, Light/Dark themes, and validated JSON backup Export/Import.
- **Security Hardening:** Self-hosted GSAP `3.12.5` (pinned SHA-384 SRI) and `Outfit` + `Inter` variable `.woff2` fonts (zero third-party origins), externalized `theme.js` / `app.js` / `styles.css` (zero inline scripts, zero inline styles), enforced Trusted Types (`qbank-ui` sanitizer), strict `vercel.json` security headers, `.vercelignore` filtering, and hardened backup import & `localStorage` validation.

## Chapters (8)
1. **GIT** — `412` MCQs · `48` Essays (13 topics: Pharynx & Esophagus · Gastric Surgery · Bariatric Surgery · Liver Surgery · Gallbladder Surgery · Pancreas · Spleen Surgery · Intestine · Peritoneum · Appendix Surgery · Anal Canal Surgery · Acute Abdomen · Minimal Invasive Surgery)
2. **Hernia** — `100` MCQs · `8` Essays
3. **Inguinoscrotal Surgery** — `12` MCQs
4. **Orthopedic Surgery** — `63` MCQs · `14` Essays
5. **Pediatric Surgery** — `46` MCQs · `7` Essays
6. **Neurosurgery** — `28` MCQs · `10` Essays
7. **Anaesthesia** — `28` MCQs · `1` Essay
8. **Cardiothoracic Surgery** — `9` MCQs

## Rebuilding Locally
```bash
python3 build.py --check-all
python3 build.py
```
