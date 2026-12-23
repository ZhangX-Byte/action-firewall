/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    // Nothing is smaller than 13 px. All sizes are rem: index.css enlarges them on wide screens.
    fontSize: {
      xs: ['0.8125rem', '1.25rem'],
      sm: ['0.875rem', '1.4rem'],
      base: ['1rem', '1.6rem'],
      lg: ['1.125rem', '1.7rem'],
      xl: ['1.375rem', '1.9rem'],
      '2xl': ['1.75rem', '2.2rem'],
      '3xl': ['2.25rem', '2.6rem'],
    },
    extend: {
      fontFamily: {
        // The CJK font comes from index.css by language. Without it Windows shows SimSun in monospace text.
        sans: ['Inter', '"Segoe UI"', 'var(--font-cjk)', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', 'Consolas', '"SFMono-Regular"', 'Menlo', 'var(--font-cjk)', 'monospace'],
      },
      colors: {
        canvas: '#F4F6F9',
        surface: '#FFFFFF',
        border: '#DFE4EC',
        // The only accent. Green, amber, red, purple and orange say how an action stands.
        accent: {
          50: '#EFF5FF', 100: '#DDE9FF', 200: '#BDD3FF', 300: '#8FB4FD', 400: '#5C8EF5',
          500: '#366FE4', 600: '#2257C8', 700: '#1B46A4', 800: '#193B84', 900: '#17336D', 950: '#0F2149',
        },
      },
    },
  },
  plugins: [],
};
