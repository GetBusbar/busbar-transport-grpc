// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold-path refusal and diagnostic formatting helpers outside the request-path lint gate.

use std::fmt;

#[cold]
#[inline(never)]
pub(crate) fn words(args: fmt::Arguments<'_>) -> String {
    fmt::format(args)
}
