// Short suffix keeps <title> within search-result display limits (~65
// chars) on sectioned pages; the previous '· Security Portfolio' pushed
// most tool titles past 70 chars.
const SITE_NAME = 'Pranith Jain';

export interface PageMetaProps {
  title: string;
  description?: string;
  section?: string;
  canonicalPath?: string;
  fullTitle?: string;
  ogImage?: string;
}

export function PageMeta({ title, description, section, canonicalPath, fullTitle, ogImage }: PageMetaProps) {
  const resolvedTitle = fullTitle ?? (section ? `${title} - ${section} · ${SITE_NAME}` : `${title} · ${SITE_NAME}`);

  const siteUrl = 'https://pranithjain.qzz.io';
  const resolvedOgImage = ogImage ? (ogImage.startsWith('http') ? ogImage : `${siteUrl}${ogImage}`) : undefined;

  const ogUrl = canonicalPath ? `${siteUrl}${canonicalPath}` : siteUrl;
  // Product surfaces (codenames + legacy section labels) are tools, not profile pages.
  const productSections = new Set([
    'CRUCIBLE',
    'PANOPTICON',
    'SCOUT',
    'ARGUS',
    'CVE & KEV Catalog',
    'Threat Intel',
    'DFIR',
  ]);
  const ogType = section && productSections.has(section) ? 'website' : 'profile';

  return (
    <>
      <title>{resolvedTitle}</title>
      {description && <meta name="description" content={description} />}
      {description && <meta property="og:description" content={description} />}
      {description && <meta name="twitter:description" content={description} />}
      <meta property="og:title" content={resolvedTitle} />
      {resolvedOgImage && <meta property="og:image" content={resolvedOgImage} />}
      {resolvedOgImage && <meta property="og:image:alt" content={resolvedTitle} />}
      <meta property="og:url" content={ogUrl} />
      <meta property="og:type" content={ogType} />
      <meta name="twitter:card" content="summary_large_image" />
      <meta name="twitter:title" content={resolvedTitle} />
      {resolvedOgImage && <meta name="twitter:image" content={resolvedOgImage} />}
      {resolvedOgImage && <meta name="twitter:image:alt" content={resolvedTitle} />}
      <meta name="twitter:site" content="@pranithjain" />
      {canonicalPath && <link rel="canonical" href={`${siteUrl}${canonicalPath}`} />}
    </>
  );
}
