import { defineCollection } from "astro:content";
import { z } from "astro/zod";
import { docsLoader } from "@astrojs/starlight/loaders";
import { docsSchema } from "@astrojs/starlight/schema";

const pageMetadataSchema = z.object({
  audience: z.string().min(1),
  prerequisites: z.array(z.string().min(1)).min(1),
  risk: z.string().min(1),
  expected_result: z.string().min(1),
  cleanup: z.string().min(1),
});

export const collections = {
  docs: defineCollection({
    loader: docsLoader(),
    schema: docsSchema({ extend: pageMetadataSchema }),
  }),
};
