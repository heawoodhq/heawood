import { createGetUrl } from 'fumadocs-core/source';

export const appName = 'Heawood';
export const siteUrl = 'https://www.heawoodhq.com';
export const description =
  'Heawood reads your AWS account and shows every path from the internet or an AI agent to your data. Open source, read-only, and it runs on your machine.';
/** A page that sets any of its own must spread these, because Next.js replaces the whole object. */
export const openGraph = { siteName: appName, type: 'website' as const, description };
export const docsRoute = '/docs';
export const docsImageRoute = '/og/docs';

export const gitConfig = {
  user: 'heawoodhq',
  repo: 'heawood',
  branch: 'main',
};

const getImageUrl = createGetUrl(docsImageRoute);

export function getPageImageUrl(page: { slugs: string[]; locale?: string }) {
  const segments = [...page.slugs, 'image.png'];

  return { segments, url: getImageUrl(segments, page.locale) };
}
