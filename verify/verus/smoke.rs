use vstd::prelude::*;

verus! {

proof fn smoke_page_align(n: nat)
    ensures
        (n * 4096) % 4096 == 0,
{
}

} // verus!

fn main() {}
