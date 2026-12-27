/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#0f1115",
        surface: "#15181e",
        elevated: "#1c2028",
        borderline: "#282e39",
        ink: {
          DEFAULT: "#edf0f5",
          secondary: "#9ba3b2",
          muted: "#6e7787",
        },
        sem: {
          red: "#e05d5d",
          amber: "#e09b3d",
          blue: "#4ea1d3",
          green: "#4ab07a",
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "-apple-system", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
