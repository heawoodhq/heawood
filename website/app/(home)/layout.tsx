import { HomeLayout } from 'fumadocs-ui/layouts/home';
import { baseOptions } from '@/lib/layout.shared';

export default function Layout({ children }: LayoutProps<'/'>) {
  const base = baseOptions();
  return (
    <HomeLayout
      {...base}
      nav={{ ...base.nav, transparentMode: 'top' }}
      links={[
        { text: 'Docs', url: '/docs' },
        { text: 'Quickstart', url: '/docs/quickstart' },
        { text: 'Rules', url: '/docs/reference/rules' },
      ]}
    >
      {children}
    </HomeLayout>
  );
}
