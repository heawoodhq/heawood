import type { Metadata } from 'next';
import { Overpass, Overpass_Mono } from 'next/font/google';
import { appName, description, openGraph, siteUrl } from '@/lib/shared';
import { Analytics } from '@/components/analytics';
import { Provider } from '@/components/provider';
import './global.css';

const sans = Overpass({ subsets: ['latin'], variable: '--font-overpass' });
const mono = Overpass_Mono({ subsets: ['latin'], variable: '--font-overpass-mono' });

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: `${appName}: find the attack paths in your cloud`, template: `%s | ${appName}` },
  description,
  openGraph,
  twitter: { card: 'summary_large_image' },
};

export default function Layout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <body className="flex flex-col min-h-screen">
        <Provider>{children}</Provider>
        <Analytics live={process.env.VERCEL_ENV === 'production'} />
      </body>
    </html>
  );
}
