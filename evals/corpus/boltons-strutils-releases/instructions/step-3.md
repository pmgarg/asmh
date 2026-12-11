# Release 3: changed requirements

Product feedback changed two requirements. Keep releases 1 and 2 except where stated.

- [B5] `human_readable_list` gains a keyword-only argument `max_items=None`. When there are more items than `max_items`, only the first `max_items` are shown and a final item `"<N> more"` stands for the rest, joined with the usual delimiter, Oxford-comma and conjunction rules: `human_readable_list(['a', 'b', 'c', 'd'], max_items=2)` is `'a, b, and 2 more'`. `max_items` below 1 raises `ValueError`.
- [B6] Changed requirement: `parse_int_list` now returns each integer only once (`'1,1-3'` gives `[1, 2, 3]`, no longer `[1, 1, 2, 3]`), still sorted, including stepped ranges from release 1.
