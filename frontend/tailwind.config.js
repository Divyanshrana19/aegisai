/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        rail: '#0f0f10',
        bg: '#141415',
        card: '#19191b',
        raised: '#232325',
        hoverRow: '#1e1e20',
        inkPrimary: '#ededed',
        inkSecondary: '#a1a1a6',
        inkMuted: '#85858b',
        accent: '#5b93e6',
        accentHover: '#70a2ec',
        semPositive: '#4cc38a',
        semCaution: '#d9a043',
        semNegative: '#e5484d',
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
