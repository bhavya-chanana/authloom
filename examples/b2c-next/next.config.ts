import type { NextConfig } from "next";

const config: NextConfig = {
  // Lets the end-to-end tests build into their own directory.
  distDir: process.env.NEXT_DIST_DIR ?? ".next",
  poweredByHeader: false,
  // authloom is loaded by Node at runtime instead of being bundled.
  serverExternalPackages: ["authloom"],
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "same-origin" },
        ],
      },
    ];
  },
};

export default config;
