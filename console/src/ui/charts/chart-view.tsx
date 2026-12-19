import { BarChart3, Table2 } from "lucide-react";
import { useState } from "react";
import { useI18n } from "@/i18n";
import { Button } from "../button";

/** Every chart has a table view, so no value depends on seeing colour or hovering. */
export function useChartView() {
  const { t } = useI18n();
  const [table, setTable] = useState(false);
  const toggle = (
    <Button size="sm" variant="ghost" onClick={() => setTable((current) => !current)}>
      {table ? <BarChart3 /> : <Table2 />}
      <span className="max-sm:sr-only">{table ? t.charts.showChart : t.charts.showTable}</span>
    </Button>
  );
  return { table, toggle };
}
