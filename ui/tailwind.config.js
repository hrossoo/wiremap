/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: { 900: '#0a0c11', 800: '#0f1218', 700: '#141822', 600: '#1b2030', 500: '#252c3f' },
        line: { DEFAULT: '#232a3a', bright: '#323b52' },
        text: { DEFAULT: '#e6e9f0', dim: '#9aa3b8', faint: '#6b7489' },
      },
      fontFamily: {
        sans: ['Inter var', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
}
