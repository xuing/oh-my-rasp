import { z } from "zod";
import { zIdList } from "./gen/zod.gen";

/** How many ids one bulk request accepts, read from the contract. */
export const idListMax = z.toJSONSchema(zIdList.shape.ids).maxItems ?? Number.POSITIVE_INFINITY;
