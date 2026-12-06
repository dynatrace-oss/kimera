import { defineRouteMiddleware } from "@astrojs/starlight/route-data";
import { getImage } from "astro:assets";

// Starlight's hero requests a 400x400 image, which crops a wide logo to a square.
const HERO_IMAGE_WIDTH = 400;

function escapeAttribute(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;");
}

export const onRequest = defineRouteMiddleware(async (context) => {
  const hero = context.locals.starlightRoute.entry.data.hero;
  if (!hero?.image || !("file" in hero.image)) return;
  const { src, attributes } = await getImage({ src: hero.image.file, width: HERO_IMAGE_WIDTH });
  const alt = escapeAttribute(hero.image.alt);
  hero.image = {
    html: `<img src="${src}" alt="${alt}" width="${attributes.width}" height="${attributes.height}" loading="eager" decoding="async" fetchpriority="high">`,
    alt: "",
  };
});
