export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 100 100" className={className} aria-hidden="true">
      <rect x="6" y="6" width="88" height="88" rx="22" fill="currentColor" />
      <rect x="35" y="35" width="30" height="30" rx="3" fill="#e5484d" transform="rotate(45 50 50)" />
    </svg>
  );
}
