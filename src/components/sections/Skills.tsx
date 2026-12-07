import { Mail, Search, Users, Shield, Cloud, Zap } from 'lucide-react';
import type { Skill } from '../../core/entities';

const iconMap: Record<string, React.ComponentType<{ className?: string }>> = {
  Mail,
  Search,
  Users,
  Shield,
  Cloud,
  Zap,
};

/**
 * Skills grid - minimal editorial. No glass, no rounded-2xl, no
 * glow. Each cluster is a thin-bordered card with an inline icon
 * and a plain bulleted list; the only colour is the brand accent on the
 * icon and the small list bullet.
 */
interface SkillsProps {
  skills: Skill[];
}

export function Skills({ skills }: SkillsProps) {
  return (
    <section id="skills" className="scroll-mt-24">
      {/* Header - matches the design-system rhythm: caps-mono kicker + a
          plain display heading + a single-line lede. */}
      <div className="mb-10 max-w-3xl">
        <div className="mb-3 text-eyebrow font-mono uppercase tracking-[0.2em] text-muted">Expertise</div>
        <h2 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-heading">Core competencies</h2>
        <p className="mt-3 text-base sm:text-lg text-muted leading-relaxed">
          Focused on threat intelligence, cyber criminology, AI security, and cloud-identity defense.
        </p>
      </div>

      <div className="grid gap-3 sm:gap-4 grid-cols-1 sm:grid-cols-2 lg:grid-cols-3">
        {skills.map((skill) => {
          const IconComponent = iconMap[skill.icon];
          return (
            <div key={skill.title} className="surface-card p-5">
              <div className="flex items-center gap-3 mb-4">
                <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-brand-50 text-brand-600 dark:bg-brand-900/30 dark:text-brand-300">
                  {IconComponent && <IconComponent className="h-4 w-4" aria-hidden="true" />}
                </span>
                <h3 className="font-display font-semibold text-lg text-heading">{skill.title}</h3>
              </div>
              <ul className="space-y-2 text-sm text-muted">
                {skill.items.map((item) => (
                  <li key={item} className="flex items-start gap-2">
                    <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-brand-500" aria-hidden="true" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
    </section>
  );
}
