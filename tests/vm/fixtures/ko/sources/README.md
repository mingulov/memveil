<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Retained source for the ordinary DMA oracle

`memveil_dma_oracle.c` is the exact source at
`276dfc74:tests/kernel/memveil_dma_oracle.c`. Its SHA-256 agrees with the
existing fixture module receipt. The source copy is test-only and does not
replace the maintained oracle or assert a fresh build. The held-open self-test
also checks the maintained oracle has no changes outside comments.
