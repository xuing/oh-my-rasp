import { z } from "zod";
import { zEnvironmentKind } from "@/api/gen/zod.gen";
import type { Catalog } from "@/i18n/catalog";
import { nameSchema, textSchema } from "@/lib/text-schemas";

export const applicationNameSchema = (t: Catalog) => nameSchema(t);

export const applicationDescriptionSchema = (t: Catalog) => textSchema(t, 500);

export const environmentNameSchema = (t: Catalog) =>
  z
    .string()
    .trim()
    .min(1, t.applications.envNameInvalid)
    .max(40, t.validation.atMost(40))
    .regex(/^[a-z0-9][a-z0-9-]*$/, t.applications.envNameInvalid);

export const environmentSchema = (t: Catalog) => z.object({ name: environmentNameSchema(t), kind: zEnvironmentKind });

export const environmentKinds = zEnvironmentKind.options;
