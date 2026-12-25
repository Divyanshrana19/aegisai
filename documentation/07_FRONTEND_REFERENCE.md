# 07 — Frontend Reference & Design System

Root folder: `frontend/` (`protectial-frontend`, React 18, TypeScript 5.6 strict, Vite 5, Tailwind CSS 3, Recharts 2, Lucide React).

## Design System (`tailwind.config.js`, `src/index.css`)

- **Neutral Ramp (Graphite)**:
  - `rail`: `#0f0f10` (sidebar, form fields, code blocks)
  - `bg`: `#141415` (viewport background)
  - `card`: `#19191b` (primary cards & tables)
  - `raised`: `#232325` (active nav item, secondary buttons, sub-tiles)
  - `hoverRow`: `#1e1e20` (subtle table/list hover)
  - Hairlines: `rgba(237, 237, 237, 0.08)` (strong `0.14`)
- **Text Roles (3 only)**:
  - `inkPrimary`: `#ededed`
  - `inkSecondary`: `#a1a1a6`
  - `inkMuted`: `#85858b`
- **Brand Accent (single chrome accent)**: `accent`: `#5b93e6` (active selection indicator, focus ring, primary chart series, crest keyline). Primary action buttons use high-contrast off-white `#ededed` with dark `#0f0f10` text.
- **Semantic Status Colors**: `semPositive` (`#4cc38a`), `semCaution` (`#d9a043`), `semNegative` (`#e5484d`). Rendered as quiet 6px status dots paired with sentence-case labels.
- **Typography**: `Inter` (weights 400, 500, rare 600) + `JetBrains Mono` (figures, offsets, request IDs, digests). `tabular-nums` applied on KPI counts, percentages, latencies, and tables. Sentence case throughout (no tracked uppercase labels).
- **Spacing & Radii**: 4px rhythm (`p-5`, `p-6`, `p-8`, `h-9` nav rows, `w-[248px]` sidebar), nested radii (`12px` card → `8px` control/tile → `6px` tag/keycap).
- **Motion**: Single easing curve `cubic-bezier(0.22, 1, 0.36, 1)`, 150ms color/surface transitions, `active:scale-[0.98]` press feedback, single 320ms fade-rise entrance (`page-enter`) on view change. No looping glows or layout-property animations.

## Corporate Emblem (`ProtectialLogo.tsx`, `public/favicon.svg`)

- Flat geometric SVG (`viewBox="0 0 40 40"`): chamfered architectural shield crest with an inner hairline frame and interlocking geometric **`PT`** monogram, accented with one crisp cobalt keyline square (`#5b93e6`) at lower right.
- Used as `variant="mark"` (favicon & login crest) and `variant="lockup"` (sidebar header with wordmark + `Privacy gateway` subtitle).

## API Client & CSRF Handling (`src/api/client.ts`, `src/api/types.ts`)

- All requests target **relative `/api/*` paths** proxied by `vite.config.ts` to `http://localhost:8080`.
- `credentials: 'same-origin'` ensures `PROTECTIAL_SESSION` and `XSRF-TOKEN` stay host-only.
- State-changing methods (`POST`, `PUT`, `DELETE`) lazily call `GET /api/auth/csrf`, attach the returned header (`X-XSRF-TOKEN`), and retry **once** after refreshing the CSRF token on HTTP `403`.
- Errors throw typed `ApiError(status, code, message)` using the backend safe error envelope.

## Components & Screens

| File | Role & Behaviour |
|---|---|
| `src/App.tsx` | Bootstraps CSRF + `/api/auth/me`, gates unauthenticated users to `LoginPage`, renders the 248px graphite sidebar with grouped `Workspace` / `Security` nav sections, hides admin screens from `EMPLOYEE`, renders footer scope notice. |
| `src/components/ProtectialLogo.tsx` | Reusable corporate `PT` emblem and lockup. |
| `src/components/StatusBadge.tsx` | Dot-and-label semantic badge (`Allow`, `Mask`, `Block`, `Pass`, `Fail`, `Error`, `Restored`, `Rejected`). |
| `src/pages/LoginPage.tsx` | Split graphite corporate sign-in panel with the `PT` emblem, calm product summary, credential form, and session/CSRF note. |
| `src/pages/OverviewPage.tsx` | 4 compact number-only stat cards + asymmetric 8/4 split (**Detected categories** horizontal bar chart + **Recent activity** feed) + admin-only **1,000-case Benchmark & ablation comparison** chart, full precision/recall/F1/FP/policy/leak/intercept/latency table, Run button, and CSV export. |
| `src/pages/WorkspacePage.tsx` | Sample prompt selector (incl. Verhoeff-valid `4912 3456 7893`), prompt form (8,000-char counter), privacy receipt bar, sanitised payload + exact serialised JSON preview, inspected post-guard response, HMAC digest, and detection/policy decisions table. |
| `src/pages/CanaryLabPage.tsx` | Scenarios `C-01`–`C-08` selector with Run single / Run all 8, computed 6-stage boundary matrix, outbound/provider/response metrics, failure diagnostics (metadata only), token restoration table, and side-by-side **Isolated policy replay** cards (`Allow` top caution bar explicitly labelled `POLICY_PERMITTED_EXPOSURE (NOT masking)`, `Mask` cobalt bar, `Block` negative bar). |
| `src/pages/AuditExplorerPage.tsx` | Search input, verdict filter, formula-safe CSV export link, metadata-only table with keyed `<Fragment>` expandable JSON detail drawers showing category counts, decision metadata, and HMAC-SHA-256 digest. |
| `src/pages/PolicyManagerPage.tsx` | Entity-category table with inline action/priority/enabled/description editing persisted via `PUT /api/admin/policies/{id}`, plus Restricted Terms create/action/enable/delete CRUD. |
