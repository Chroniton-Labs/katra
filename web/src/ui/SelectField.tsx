// A select, styled like the console's picker. Apart from the other shared
// pieces so that a page without one doesn't load it.

import { Button as AriaButton, FieldError, Label, ListBox, ListBoxItem, Popover, Select, SelectValue, Text } from "react-aria-components";

export interface Option {
  value: string;
  label: string;
}

// React Aria needs a key for every option; "" stands for none.
const noneKey = "-";

/** One of a list too long for radio buttons, as a select. */
export function SelectField({
  label,
  name,
  value,
  onChange,
  options,
  description,
  isDisabled,
}: {
  label: string;
  name?: string;
  value: string;
  onChange: (v: string) => void;
  options: Option[];
  description?: string;
  isDisabled?: boolean;
}) {
  const items = options.map((o) => ({ id: o.value || noneKey, label: o.label }));
  return (
    <Select
      name={name}
      value={value || noneKey}
      onChange={(k) => onChange(k === null || k === noneKey ? "" : String(k))}
      isDisabled={isDisabled}
      className="field select"
    >
      <Label>{label}</Label>
      <AriaButton className="select-button">
        <SelectValue />
        <span aria-hidden="true">▾</span>
      </AriaButton>
      {description && <Text slot="description">{description}</Text>}
      <FieldError />
      <Popover className="picker-popover" placement="bottom start">
        <ListBox className="picker-list" items={items}>
          {(o) => (
            <ListBoxItem id={o.id} textValue={o.label} className="picker-item">
              {o.label}
            </ListBoxItem>
          )}
        </ListBox>
      </Popover>
    </Select>
  );
}
