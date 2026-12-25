import { ImageResponse } from 'next/og';

export const dynamic = 'force-static';
export const alt = 'Heawood: in the cloud, everything is next door';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

const tints = ['#f0666a', '#f7d154', '#f7a35c', '#b9a5f0', '#7fd0a0', '#f49ac1', '#7ccbe8'];

export default function Image() {
  return new ImageResponse(
    <div style={{ width: '100%', height: '100%', display: 'flex', flexDirection: 'column', background: '#d3e6ee', color: '#14233a' }}>
      <div style={{ display: 'flex', flexDirection: 'column', flex: 1, justifyContent: 'center', padding: '0 80px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 20, fontSize: 40 }}>
          <svg width="56" height="56" viewBox="0 0 100 100">
            <rect x="6" y="6" width="88" height="88" rx="22" fill="#14233a" />
            <rect x="35" y="35" width="30" height="30" rx="3" fill="#e5484d" transform="rotate(45 50 50)" />
          </svg>
          Heawood
        </div>
        <div style={{ fontSize: 92, lineHeight: 1.05, letterSpacing: -3, marginTop: 36 }}>In the cloud, everything is next door.</div>
        <div style={{ fontSize: 34, marginTop: 28, color: '#3b4d64' }}>Find the paths from the internet to your data.</div>
      </div>
      <div style={{ display: 'flex', height: 56 }}>
        {tints.map((t) => (
          <div key={t} style={{ flex: 1, background: t }} />
        ))}
      </div>
    </div>,
    size,
  );
}
