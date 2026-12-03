import type { ReactNode } from "react";
import "./globals.css";

export const metadata = { title: "B2C Shop" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <h1>B2C Shop</h1>
        {children}
      </body>
    </html>
  );
}
