import { main, reportStartupFailure } from "./main";

if (import.meta.main) {
  void main().catch(reportStartupFailure);
}
