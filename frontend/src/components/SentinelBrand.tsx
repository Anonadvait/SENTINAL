import styles from "./SentinelBrand.module.css";

export function SentinelBrand() {
  return (
    <span className={styles.brand}>
      <span className={styles.mark} aria-hidden="true"><i /><i /><i /></span>
      Sentinel
    </span>
  );
}
