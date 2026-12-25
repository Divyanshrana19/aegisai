package com.aegisai.gateway.normalization;

import java.util.List;

/**
 * Result of bounded text normalisation retaining exact character-to-original span mappings.
 * Decoded Base64 candidates remain strictly in memory and are excluded from toString().
 */
public final class NormalizedText {

    public record MappedView(
            String text,
            int[] originalStarts,
            int[] originalEnds,
            String[] appliedTransforms
    ) {
        public int toOriginalStart(int normStart) {
            if (text.isEmpty() || originalStarts.length == 0) {
                return 0;
            }
            int idx = Math.max(0, Math.min(normStart, originalStarts.length - 1));
            return originalStarts[idx];
        }

        public int toOriginalEnd(int normEndExclusive) {
            if (text.isEmpty() || originalEnds.length == 0) {
                return 0;
            }
            int idx = Math.max(0, Math.min(normEndExclusive - 1, originalEnds.length - 1));
            return originalEnds[idx];
        }

        public String evidenceBetween(int normStart, int normEndExclusive) {
            StringBuilder sb = new StringBuilder();
            int start = Math.max(0, Math.min(normStart, appliedTransforms.length));
            int end = Math.max(start, Math.min(normEndExclusive, appliedTransforms.length));
            boolean homoglyph = false;
            boolean zeroWidth = false;
            boolean dashOrSpace = false;
            boolean leet = false;
            for (int i = start; i < end; i++) {
                String t = appliedTransforms[i];
                if (t == null || t.isEmpty()) {
                    continue;
                }
                if (t.contains("HOMOGLYPH")) homoglyph = true;
                if (t.contains("ZERO_WIDTH")) zeroWidth = true;
                if (t.contains("UNICODE_SPACE_OR_DASH")) dashOrSpace = true;
                if (t.contains("LEETSPEAK")) leet = true;
            }
            if (homoglyph) append(sb, "HOMOGLYPH");
            if (zeroWidth) append(sb, "ZERO_WIDTH_STRIPPED");
            if (dashOrSpace) append(sb, "UNICODE_SPACE_OR_DASH");
            if (leet) append(sb, "LEETSPEAK");
            return sb.toString();
        }

        private static void append(StringBuilder sb, String token) {
            if (sb.length() > 0) sb.append(",");
            sb.append(token);
        }
    }

    public record Base64Candidate(
            int originalStart,
            int originalEnd,
            String decodedText
    ) {
        @Override
        public String toString() {
            return "Base64Candidate[start=" + originalStart + ", end=" + originalEnd + ", decodedLen=" + decodedText.length() + "]";
        }
    }

    private final String original;
    private final MappedView primaryView;
    private final MappedView leetspeakView;
    private final List<Base64Candidate> base64Candidates;
    private final boolean spacingCollapseEnabled;

    public NormalizedText(
            String original,
            MappedView primaryView,
            MappedView leetspeakView,
            List<Base64Candidate> base64Candidates,
            boolean spacingCollapseEnabled
    ) {
        this.original = original;
        this.primaryView = primaryView;
        this.leetspeakView = leetspeakView;
        this.base64Candidates = List.copyOf(base64Candidates);
        this.spacingCollapseEnabled = spacingCollapseEnabled;
    }

    public String getOriginal() {
        return original;
    }

    public MappedView getPrimaryView() {
        return primaryView;
    }

    public MappedView getLeetspeakView() {
        return leetspeakView;
    }

    public List<Base64Candidate> getBase64Candidates() {
        return base64Candidates;
    }

    public boolean isSpacingCollapseEnabled() {
        return spacingCollapseEnabled;
    }

    @Override
    public String toString() {
        return "NormalizedText[len=" + original.length() + ", base64Candidates=" + base64Candidates.size() + "]";
    }
}
