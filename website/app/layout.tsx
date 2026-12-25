import type { Metadata } from 'next';
import { Overpass, Overpass_Mono } from 'next/font/google';
import { appName, siteUrl } from '@/lib/shared';
import { Provider } from '@/components/provider';
import './global.css';

const sans = Overpass({ subsets: ['latin'], variable: '--font-overpass' });
const mono = Overpass_Mono({ subsets: ['latin'], variable: '--font-overpass-mono' });

const description =
  'Heawood reads your AWS account and shows every path from the internet or an AI agent to your data. Open source, read-only, and it runs on your machine.';

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: `${appName}: find the attack paths in your cloud`, template: `%s | ${appName}` },
  description,
  openGraph: { siteName: appName, type: 'website', description },
  twitter: { card: 'summary_large_image' },
};

export default function Layout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <body className="flex flex-col min-h-screen">
        <Provider>{children}</Provider>
      </body>
    </html>
  );
}
