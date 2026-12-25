/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#070b14',
          900: '#0b1220',
          850: '#0f182a',
          800: '#131f35',
        },
      },
    },
  },
  plugins: [],
}
