import Script from 'next/script';

const id = 'GTM-T63F6WVW';

/** Google Tag Manager, on the live site only, so that previews and local builds don't count as visits. */
export function Analytics() {
  if (process.env.VERCEL_ENV !== 'production') return null;
  return (
    <>
      <Script id="gtm-start">{`
        window.dataLayer = window.dataLayer || [];
        function gtag(){dataLayer.push(arguments);}
        gtag('js', new Date());
      `}</Script>
      <Script src={`https://www.googletagmanager.com/gtm.js?id=${id}`} />
    </>
  );
}
