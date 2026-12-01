/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    './index.html',
    './src/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['Space Grotesk', 'Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      colors: {
        cyber: {
          bg: '#040711',
          surface: '#070D1D',
          card: '#0B132B',
          elevated: '#111C3D',
          neon: '#00FF9D',
          emerald: '#10B981',
          cyan: '#06B6D4',
          blue: '#3B82F6',
          purple: '#7C3AED',
          amber: '#F59E0B',
          crimson: '#EF4444',
        },
      },
      boxShadow: {
        'neon-green': '0 0 20px rgba(0, 255, 157, 0.18), inset 0 0 12px rgba(0, 255, 157, 0.06)',
        'neon-purple': '0 0 24px rgba(124, 58, 237, 0.22)',
        'neon-blue': '0 0 24px rgba(59, 130, 246, 0.2)',
        'neon-red': '0 0 20px rgba(239, 68, 68, 0.24)',
        'glass': '0 8px 32px rgba(2, 6, 23, 0.55)',
      },
      backgroundImage: {
        'cyber-grid': 'linear-gradient(to right, rgba(59, 130, 246, 0.06) 1px, transparent 1px), linear-gradient(to bottom, rgba(59, 130, 246, 0.06) 1px, transparent 1px)',
        'cyber-radial': 'radial-gradient(ellipse at top right, rgba(124, 58, 237, 0.16), transparent 50%), radial-gradient(ellipse at bottom left, rgba(0, 255, 157, 0.09), transparent 50%)',
      },
    },
  },
  plugins: [],
}
