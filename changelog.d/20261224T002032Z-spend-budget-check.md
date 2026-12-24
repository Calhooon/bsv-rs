### Speed: a script's run asks its memory budget cheaply where it is nowhere near it

0.11.0 gave every script run one memory budget, judged before each allocation, and counted all the run holds each time it asked. A run now reads one upper bound of that count first: both stacks' bytes, the chunk headers and 32 bytes for each slot the stacks have reserved, which what the run holds never passes. Where that bound leaves room the answer is the one the exact count gives; where it does not, the exact count is made as before and decides. An arithmetic step asks once where it asked twice. Every verdict, every decline and its place before the allocation, every error text and every work figure is the one 0.11.0 gives.

Instructions, 0.10.0 to 0.11.0 to this change, counted on an Apple M5 Max with rustc 1.100.1 and one codegen unit (the percentages are against 0.10.0). These are not the hosted counts of `speed-stage1.yml`, which read 0.11.0 at +15.60 to +19.83 percent and +12.84 percent on the same rows and have not read this change:

- `script_spend/seed_block`: 425,785,361 to 496,591,746 (+16.63%) to 430,646,357 (+1.14%).
- `numbers/spend_loop/OP_ADD/8`: 2,687,891 to 3,399,596 (+26.48%) to 2,739,694 (+1.93%).
- `numbers/spend_loop/OP_ADD/9`: 2,702,613 to 3,416,730 (+26.42%) to 2,771,598 (+2.55%).
- `numbers/spend_loop/OP_MUL/8`: 2,680,312 to 3,393,270 (+26.60%) to 2,749,723 (+2.59%).
- `numbers/spend_loop/OP_MUL/9`: 3,250,396 to 3,969,068 (+22.11%) to 3,298,712 (+1.49%).
- `numbers/spend_loop/OP_DIV/8`: 2,393,655 to 3,112,993 (+30.05%) to 2,442,447 (+2.04%).
- `numbers/spend_loop/OP_DIV/9`: 2,409,530 to 3,129,872 (+29.90%) to 2,458,466 (+2.03%).

Pinned by three tests in `src/script/spend/limits_tests.rs`: `the_quick_reading_of_the_budget_answers_as_the_exact_one`, over generated stacks and budgets on both sides of each figure where either reading turns, `a_copy_is_asked_of_the_budget_to_the_byte` and `a_short_numbers_read_is_asked_of_the_budget_to_the_byte`.

Migration: none.
