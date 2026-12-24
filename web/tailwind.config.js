/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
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
        sans: ['Inter', '"Console Sans"', 'var(--font-cjk)', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'var(--font-cjk)', 'monospace'],
      },
      colors: {
        // Aligned 1:1 with the official website Swiss/Linear light palette (docs/style.css).
        canvas: '#FAFAFA',
        surface: '#FFFFFF',
        border: '#E4E4E7',
        slate: {
          50: '#FAFAFA',
          100: '#F4F4F5',
          200: '#E4E4E7',
          300: '#D4D4D8',
          400: '#A1A1AA',
          500: '#71717A',
          600: '#52525B',
          700: '#3F3F46',
          800: '#27272A',
          900: '#09090B',
          950: '#09090B',
        },
        // Website primary ink button (#09090B hover #27272A).
        navy: {
          500: '#3F3F46',
          600: '#27272A',
          700: '#09090B',
          800: '#09090B',
        },
        // Website Cobalt Blue (#2563EB) active rail & focus accent.
        accent: {
          50: '#EFF6FF',
          100: '#DBEAFE',
          200: '#BFDBFE',
          300: '#93C5FD',
          400: '#60A5FA',
          500: '#3B82F6',
          600: '#2563EB',
          700: '#1D4ED8',
          800: '#1E40AF',
          900: '#1E3A8A',
          950: '#172554',
        },
      },
      boxShadow: {
        panel: '0 1px 2px rgb(9 9 11 / 0.04)',
        tile: '0 1px 2px rgb(9 9 11 / 0.04)',
        press: '0 1px 2px rgb(9 9 11 / 0.14)',
      },
    },
  },
  plugins: [],
};
