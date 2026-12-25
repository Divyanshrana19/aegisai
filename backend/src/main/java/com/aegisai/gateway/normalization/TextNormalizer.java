package com.aegisai.gateway.normalization;

import com.aegisai.gateway.normalization.NormalizedText.Base64Candidate;
import com.aegisai.gateway.normalization.NormalizedText.MappedView;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bounded, deterministic obfuscation normaliser preserving original source-span offsets.
 * Base64 decoding is non-recursive, size-capped (default 4 KB), and maps any inner finding
 * to the entire original encoded token (Appendix C.2).
 */
public class TextNormalizer {

    private static final Pattern BASE64_TOKEN = Pattern.compile(
            "(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=_-])"
    );

    // Documented bounded homoglyph map (Cyrillic/Greek lookalikes to ASCII)
    private static final Map<Character, Character> HOMOGLYPHS = Map.ofEntries(
            Map.entry('\u0410', 'A'), Map.entry('\u0430', 'a'), // Cyrillic А/а
            Map.entry('\u0412', 'B'), Map.entry('\u0432', 'b'), // Cyrillic В/в
            Map.entry('\u0421', 'C'), Map.entry('\u0441', 'c'), // Cyrillic С/с
            Map.entry('\u0415', 'E'), Map.entry('\u0435', 'e'), // Cyrillic Е/е
            Map.entry('\u041D', 'H'), Map.entry('\u043D', 'h'), // Cyrillic Н/н
            Map.entry('\u0406', 'I'), Map.entry('\u0456', 'i'), // Cyrillic І/і
            Map.entry('\u0408', 'J'), Map.entry('\u0458', 'j'), // Cyrillic Ј/ј
            Map.entry('\u041A', 'K'), Map.entry('\u043A', 'k'), // Cyrillic К/к
            Map.entry('\u041C', 'M'), Map.entry('\u043C', 'm'), // Cyrillic М/м
            Map.entry('\u041E', 'O'), Map.entry('\u043E', 'o'), // Cyrillic О/о
            Map.entry('\u0420', 'P'), Map.entry('\u0440', 'p'), // Cyrillic Р/р
            Map.entry('\u0405', 'S'), Map.entry('\u0455', 's'), // Cyrillic Ѕ/ѕ
            Map.entry('\u0422', 'T'), Map.entry('\u0442', 't'), // Cyrillic Т/т
            Map.entry('\u0425', 'X'), Map.entry('\u0445', 'x'), // Cyrillic Х/х
            Map.entry('\u0423', 'Y'), Map.entry('\u0443', 'y'), // Cyrillic У/у
            Map.entry('\u0417', '3'),                           // Cyrillic З
            Map.entry('\u0391', 'A'), Map.entry('\u0392', 'B'), // Greek Α, Β
            Map.entry('\u0395', 'E'), Map.entry('\u0396', 'Z'), // Greek Ε, Ζ
            Map.entry('\u0397', 'H'), Map.entry('\u0399', 'I'), // Greek Η, Ι
            Map.entry('\u039A', 'K'), Map.entry('\u039C', 'M'), // Greek Κ, Μ
            Map.entry('\u039D', 'N'), Map.entry('\u039F', 'O'), // Greek Ν, Ο
            Map.entry('\u03A1', 'P'), Map.entry('\u03A4', 'T'), // Greek Ρ, Τ
            Map.entry('\u03A5', 'Y'), Map.entry('\u03A7', 'X'), // Greek Υ, Χ
            Map.entry('\u03BF', 'o')                            // Greek ο
    );

    // Documented bounded leetspeak substitution map (applied ONLY on secondary keyword/term view)
    private static final Map<Character, Character> LEETSPEAK = Map.ofEntries(
            Map.entry('0', 'O'),
            Map.entry('1', 'I'),
            Map.entry('3', 'E'),
            Map.entry('4', 'A'),
            Map.entry('5', 'S'),
            Map.entry('7', 'T'),
            Map.entry('@', 'A'),
            Map.entry('$', 'S'),
            Map.entry('!', 'I')
    );

    public NormalizedText normalize(String input, NormalizationConfig config) {
        String safeInput = input == null ? "" : input;
        MappedView primary = buildPrimaryView(safeInput, config);
        MappedView leetspeak = config.enableLeetspeak() ? buildLeetspeakView(primary) : primary;
        List<Base64Candidate> base64Candidates = config.enableBase64()
                ? extractBase64Candidates(safeInput, config.base64MinChars(), config.base64MaxDecodedBytes())
                : List.of();
        return new NormalizedText(safeInput, primary, leetspeak, base64Candidates, config.enableSpacingCollapse());
    }

    private MappedView buildPrimaryView(String input, NormalizationConfig config) {
        int len = input.length();
        StringBuilder sb = new StringBuilder(len);
        int[] starts = new int[len];
        int[] ends = new int[len];
        String[] tags = new String[len];
        int out = 0;
        boolean droppedZeroWidthBeforeNext = false;
        int pendingZeroWidthStart = -1;

        for (int i = 0; i < len; i++) {
            char ch = input.charAt(i);
            if (config.enableZeroWidthStrip() && isZeroWidth(ch)) {
                if (!droppedZeroWidthBeforeNext) {
                    pendingZeroWidthStart = i;
                    droppedZeroWidthBeforeNext = true;
                }
                // If there was a previous char, widen its originalEnd only if needed on next char
                continue;
            }

            char mapped = ch;
            String tag = "";

            if (config.enableHomoglyphs()) {
                Character fullwidth = mapFullwidthAscii(ch);
                if (fullwidth != null) {
                    mapped = fullwidth;
                    tag = "HOMOGLYPH";
                } else {
                    Character homo = HOMOGLYPHS.get(ch);
                    if (homo != null) {
                        mapped = homo;
                        tag = "HOMOGLYPH";
                    }
                }
            }

            if (config.enableSpacingCollapse()) {
                if (isUnicodeDash(mapped)) {
                    mapped = '-';
                    tag = combineTag(tag, "UNICODE_SPACE_OR_DASH");
                } else if (isUnicodeSpace(mapped)) {
                    mapped = ' ';
                    tag = combineTag(tag, "UNICODE_SPACE_OR_DASH");
                }
            }

            int origStart = i;
            if (droppedZeroWidthBeforeNext) {
                tag = combineTag(tag, "ZERO_WIDTH_STRIPPED");
                // Only fold leading zero-width into span if inside a word (preceding char was emitted)
                if (out > 0 && !Character.isWhitespace(ch) && ends[out - 1] == pendingZeroWidthStart) {
                    ends[out - 1] = i;
                }
                droppedZeroWidthBeforeNext = false;
                pendingZeroWidthStart = -1;
            }

            sb.append(mapped);
            starts[out] = origStart;
            ends[out] = i + 1;
            tags[out] = tag;
            out++;
        }

        // If trailing zero-width chars appeared right after a token, extend last char end cleanly
        if (droppedZeroWidthBeforeNext && out > 0) {
            ends[out - 1] = len;
            tags[out - 1] = combineTag(tags[out - 1], "ZERO_WIDTH_STRIPPED");
        }

        int[] finalStarts = new int[out];
        int[] finalEnds = new int[out];
        String[] finalTags = new String[out];
        System.arraycopy(starts, 0, finalStarts, 0, out);
        System.arraycopy(ends, 0, finalEnds, 0, out);
        System.arraycopy(tags, 0, finalTags, 0, out);
        return new MappedView(sb.toString(), finalStarts, finalEnds, finalTags);
    }

    private MappedView buildLeetspeakView(MappedView primary) {
        String text = primary.text();
        int len = text.length();
        StringBuilder sb = new StringBuilder(len);
        String[] tags = new String[len];
        for (int i = 0; i < len; i++) {
            char ch = text.charAt(i);
            Character sub = LEETSPEAK.get(ch);
            if (sub != null) {
                sb.append(sub);
                tags[i] = combineTag(primary.appliedTransforms()[i], "LEETSPEAK");
            } else {
                sb.append(ch);
                tags[i] = primary.appliedTransforms()[i];
            }
        }
        return new MappedView(
                sb.toString(),
                primary.originalStarts().clone(),
                primary.originalEnds().clone(),
                tags
        );
    }

    private List<Base64Candidate> extractBase64Candidates(String original, int minChars, int maxDecodedBytes) {
        List<Base64Candidate> results = new ArrayList<>();
        Matcher matcher = BASE64_TOKEN.matcher(original);
        Base64.Decoder decoder = Base64.getDecoder();

        while (matcher.find()) {
            String candidate = matcher.group(1);
            if (candidate.length() < minChars) {
                continue;
            }
            // Reject obviously oversized encoded tokens before decoding (4 chars -> 3 bytes)
            long approxBytes = (candidate.length() / 4L) * 3L;
            if (approxBytes > maxDecodedBytes + 3L) {
                continue;
            }
            if (candidate.length() % 4 != 0) {
                continue;
            }
            // Avoid decoding pure alphabetic ordinary words unless clearly padded/mixed
            if (isPureLettersLowercase(candidate)) {
                continue;
            }
            byte[] decoded;
            try {
                decoded = decoder.decode(candidate);
            } catch (IllegalArgumentException ex) {
                continue;
            }
            if (decoded.length == 0 || decoded.length > maxDecodedBytes) {
                continue;
            }
            String decodedText = decodePrintableUtf8(decoded);
            if (decodedText == null || decodedText.isBlank()) {
                continue;
            }
            results.add(new Base64Candidate(matcher.start(1), matcher.end(1), decodedText));
        }
        return results;
    }

    private static String decodePrintableUtf8(byte[] bytes) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String text;
        try {
            text = decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
        int printable = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t') {
                printable++;
            }
        }
        if (text.isEmpty() || ((double) printable / text.length()) < 0.90) {
            return null;
        }
        return text;
    }

    private static boolean isPureLettersLowercase(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z')) {
                return false;
            }
        }
        return true;
    }

    private static boolean isZeroWidth(char ch) {
        return ch == '\u200B' || ch == '\u200C' || ch == '\u200D' || ch == '\uFEFF' || ch == '\u00AD' || ch == '\u2060';
    }

    private static Character mapFullwidthAscii(char ch) {
        if (ch >= '\uFF01' && ch <= '\uFF5E') {
            return (char) (ch - 0xFEE0);
        }
        return null;
    }

    private static boolean isUnicodeSpace(char ch) {
        return ch == '\u00A0' || ch == '\u2000' || ch == '\u2001' || ch == '\u2002'
                || ch == '\u2003' || ch == '\u2007' || ch == '\u2008' || ch == '\u2009'
                || ch == '\u200A' || ch == '\u202F' || ch == '\u205F' || ch == '\u3000';
    }

    private static boolean isUnicodeDash(char ch) {
        return ch == '\u2010' || ch == '\u2011' || ch == '\u2012'
                || ch == '\u2013' || ch == '\u2014' || ch == '\u2015' || ch == '\u2212';
    }

    private static String combineTag(String existing, String addition) {
        if (existing == null || existing.isEmpty()) {
            return addition;
        }
        if (existing.contains(addition)) {
            return existing;
        }
        return existing + "," + addition;
    }
}
