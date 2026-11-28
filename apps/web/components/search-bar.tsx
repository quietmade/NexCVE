"use client";

import { FormEvent, useState } from "react";

export function SearchBar({
  initialValue = "",
  onSearch,
}: {
  initialValue?: string;
  onSearch: (value: string) => void;
}) {
  const [value, setValue] = useState(initialValue);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onSearch(value.trim());
  }

  return (
    <form className="search-bar" onSubmit={submit} role="search">
      <label className="sr-only" htmlFor="vulnerability-search">Search CVE or keyword</label>
      <span className="search-icon" aria-hidden="true">⌕</span>
      <input
        id="vulnerability-search"
        value={value}
        onChange={(event) => setValue(event.target.value)}
        placeholder="Search CVE ID, vendor, product, or keyword"
        autoComplete="off"
        spellCheck={false}
      />
      {value && (
        <button
          type="button"
          className="clear-search"
          onClick={() => {
            setValue("");
            onSearch("");
          }}
        >
          Clear
        </button>
      )}
      <button className="button button-primary" type="submit">Search</button>
    </form>
  );
}
