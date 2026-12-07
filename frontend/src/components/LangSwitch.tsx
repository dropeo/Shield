import { Lang, setLang, tr, useLang } from "../i18n";

/** PT | EN em texto, pequeno e discreto. */
export default function LangSwitch({ className = "" }: { className?: string }) {
  const lang = useLang();
  return (
    <div className={`lang-switch ${className}`} role="group" aria-label={tr("Idioma", "Language")}>
      {(["pt", "en"] as Lang[]).map((l, i) => (
        <span key={l}>
          {i > 0 && <span className="lang-sep" aria-hidden="true">|</span>}
          <button type="button" lang={l} aria-pressed={lang === l} onClick={() => setLang(l)} title={l === "pt" ? "Português" : "English"}>
            {l.toUpperCase()}
          </button>
        </span>
      ))}
    </div>
  );
}
