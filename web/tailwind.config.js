/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    // Nothing is smaller than 13 px. All sizes are rem: index.css enlarges them on wide screens.
    fontSize: {
      xs: ['0.8125rem', '1.125rem'],
      sm: ['0.875rem', '1.3125rem'],
      base: ['0.9375rem', '1.4375rem'],
      lg: ['1.0625rem', '1.5rem'],
      xl: ['1.25rem', '1.75rem'],
      '2xl': ['1.5rem', '2rem'],
      '3xl': ['1.875rem', '2.25rem'],
      '4xl': ['2.25rem', '2.625rem'],
      '5xl': ['2.75rem', '3.125rem'],
    },
    extend: {
      fontFamily: {
        // The CJK font comes from index.css by language. Without it Windows shows SimSun in monospace text.
        sans: ['"Console Sans"', 'var(--font-cjk)', '"Segoe UI"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Cascadia Mono"', 'Consolas', '"SFMono-Regular"', 'Menlo', 'var(--font-cjk)', 'monospace'],
      },
      colors: {
        canvas: '#F5F2EE',
        surface: '#FFFFFF',
        border: '#E9E4DD',
        // Surfaces and lines are as warm as the pictures, text gets closer to navy the darker it is.
        slate: {
          50: '#FAF8F5', 100: '#F3F0EB', 200: '#E8E3DB', 300: '#D2CBC1', 400: '#99958F',
          500: '#666670', 600: '#53555F', 700: '#393F50', 800: '#1B2C4F', 900: '#0B1B3A', 950: '#071229',
        },
        // What one presses to go on.
        navy: { 500: '#1D4A94', 600: '#0F3576', 700: '#0B2D66', 800: '#08224F' },
        // Where one is and what waits for a person. Text in it needs 700 or darker.
        accent: {
          50: '#FFF4ED', 100: '#FFE6D8', 200: '#FFCBAF', 300: '#FFA87B', 400: '#FF8548',
          500: '#FA6420', 600: '#CF4307', 700: '#B1390A', 800: '#8C300D', 900: '#6F290F', 950: '#3F1406',
        },
      },
      boxShadow: {
        panel: '0 1px 2px rgb(64 48 32 / 0.05), 0 8px 24px -14px rgb(64 48 32 / 0.18)',
        tile: '0 1px 2px rgb(64 48 32 / 0.06), 0 6px 14px -6px rgb(64 48 32 / 0.16)',
        press: '0 6px 14px -8px rgb(11 45 102 / 0.6)',
      },
    },
  },
  plugins: [],
};
