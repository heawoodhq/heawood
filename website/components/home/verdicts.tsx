'use client';

import { useState } from 'react';

type Verdict = 'deny' | 'ask' | 'pass';

const words: Record<Verdict, string> = { deny: 'Denied', ask: 'Asks you', pass: 'No objection' };

// What the hook answered for each command, against the sample account in
// pkg/providers/aws/testdata/plan/account.json.
const checks: { does: string; command: string; verdict: Verdict; answer?: string; note: string }[] = [
  {
    does: 'Open SSH to everyone',
    command: 'aws ec2 authorize-security-group-ingress --group-id sg-default --protocol tcp --port 22 --cidr 0.0.0.0/0',
    verdict: 'deny',
    answer:
      'It has not run. If it did, these problems would be new:\nHIGH HW-NET-001: Security group opens SSH to the internet (default (sg-default)). Instead: Allow only the addresses that need it.',
    note: 'The agent reads this answer, so it can try the narrower rule itself.',
  },
  {
    does: 'Apply Terraform with no plan',
    command: 'terraform apply -auto-approve',
    verdict: 'deny',
    answer:
      'An apply without a saved plan can\'t be checked. Run "terraform plan -out=tfplan" on its own, then "terraform apply tfplan" on its own.',
    note: 'With a saved plan, Heawood reads what will change before it does.',
  },
  {
    does: 'Make a bucket public',
    command: 'aws s3api put-bucket-policy --bucket acme-customer-data --policy \'{… "Principal": "*", "Action": "s3:GetObject" …}\'',
    verdict: 'pass',
    note: 'This account blocks public access to every bucket, so the policy would open nothing. Heawood checks the result, not the wording.',
  },
  {
    does: 'Create a Kubernetes cluster',
    command: 'aws eks create-cluster --name prod',
    verdict: 'ask',
    answer: 'Not checked: aws eks create-cluster: not modelled.',
    note: 'When Heawood can’t work out what a change does, it says so and leaves the decision to you.',
  },
  {
    does: 'Go through another program',
    command: 'aws-vault exec prod -- aws iam attach-role-policy --role-name app --policy-arn arn:aws:iam::aws:policy/AdministratorAccess',
    verdict: 'ask',
    answer:
      'It changes cloud resources through aws-vault, which can change what it does or the account it is for, so it was not checked.',
    note: 'The snapshot may be of a different account from the one aws-vault signs in to.',
  },
  {
    does: 'List buckets',
    command: 'aws s3 ls',
    verdict: 'pass',
    note: 'It changes nothing, so your usual permissions apply and the agent carries on.',
  },
];

export function Verdicts() {
  const [chosen, choose] = useState(0);
  const check = checks[chosen];
  return (
    <div className="verdicts">
      <fieldset>
        <legend>The agent wants to</legend>
        {checks.map((c, i) => (
          <label key={c.does}>
            <input type="radio" name="command" checked={i === chosen} onChange={() => choose(i)} />
            <span>{c.does}</span>
          </label>
        ))}
      </fieldset>
      <div className="verdict" data-verdict={check.verdict} aria-live="polite">
        <pre tabIndex={0} aria-label="Command">
          <code>{check.command}</code>
        </pre>
        <p className="verdict-word">{words[check.verdict]}</p>
        {check.answer && <p className="verdict-answer">{check.answer}</p>}
        <p className="verdict-note">{check.note}</p>
      </div>
    </div>
  );
}
