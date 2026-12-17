import itertools
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial, singledispatch
from typing import Any

from sage.crypto.sbox import SBox
from sage.matrix.constructor import block_matrix, identity_matrix, matrix
from sage.rings.finite_rings.finite_field_constructor import GF

# the correct module is infered from the symlink.
#
# Very unstable I rekon, but it is the simplest way
# to do this ¯\_(ツ)_/¯
from civerly import model_options as MO
from civerly.component import (
    AND_CVL,
    C_CVL,
    I_CVL,
    ROT_AND_CVL,
    XOR_CVL,
    Component,
    ConstXOR_CVL,
    LinearLayer_CVL,
    ModAdd_CVL,
    PermuteLayer_CVL,
    SBox_CVL,
)


def add_to_opts(input_: dict, **kw) -> dict:
    return {**input_, **kw}


def append_ll_opts(opts) -> dict:
    Opts = ()
    for a in MO.LINEAR_LAYER_MODELING:
        t = dict(opts)
        t["linear_layer_modeling"] = a
        Opts += (t,)

    return Opts


def append_sb_opts(opts) -> dict:
    Opts = ()
    for a in MO.SBOX_MODELING:
        t = dict(opts)
        t["sbox_modeling"] = a
        Opts += (t,)

    return Opts


# should be four here
milp_domains = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": tuple(MO.GRANULARITY),
    "cryptanalysis": tuple(MO.CRYPTANALYSIS),
}

# two here
sat_domains = {
    "optimization": (MO.OPTIMIZATION.SAT,),
    "granularity": (MO.GRANULARITY.BITWISE,),
    "cryptanalysis": tuple(MO.CRYPTANALYSIS),
}

generic_domains = sat_domains, milp_domains

ana_indep_domains_sat = {
    "optimization": (MO.OPTIMIZATION.SAT,),
    "granularity": (MO.GRANULARITY.BITWISE,),
    "cryptanalysis": (MO.CRYPTANALYSIS.DIFFERENTIAL,),
}
ana_indep_domains_milp = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": tuple(MO.GRANULARITY),
    "cryptanalysis": (MO.CRYPTANALYSIS.DIFFERENTIAL,),
}


# ----------------------------------------------------------------- *)
sat_ll_domains = {
    **sat_domains,
    "linear_layer_modeling": (
        MO.LINEAR_LAYER_MODELING.EXCLUDE_ODD,
        MO.LINEAR_LAYER_MODELING.MORE_DUMMIES,
    ),
}

milp_bit_ll_domains = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": (MO.GRANULARITY.BITWISE,),
    "cryptanalysis": tuple(MO.CRYPTANALYSIS),
    "linear_layer_modeling": (
        MO.LINEAR_LAYER_MODELING.CONVEX_HULL,
        MO.LINEAR_LAYER_MODELING.MORE_DUMMIES,
    ),
}

milp_word_ll_domains = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": (MO.GRANULARITY.WORDWISE,),
    "cryptanalysis": tuple(MO.CRYPTANALYSIS),
    "linear_layer_modeling": (
        MO.LINEAR_LAYER_MODELING.GENERALIZED_WORDWISE,
        MO.LINEAR_LAYER_MODELING.BRANCH_NUMBER,
    ),
}
# ----------------------------------------------------------------- *)

sat_sb_domains = {
    **sat_domains,
    "sbox_modeling": (
        MO.SBOX_MODELING.LOGICAL_COND,
        MO.SBOX_MODELING.LOGICAL_COND_ESPRESSO,
    ),
}

# rot-and specifc
rotand_lin_domains = {
    "optimization": (MO.OPTIMIZATION.SAT,),
    "cryptanalysis": (MO.CRYPTANALYSIS.LINEAR,),
    "granularity": (MO.GRANULARITY.BITWISE,),
    "sbox_modeling": (
        MO.SBOX_MODELING.LOGICAL_COND,
        MO.SBOX_MODELING.LOGICAL_COND_ESPRESSO,
    ),
}

rotand_diff_domains = {
    "optimization": (MO.OPTIMIZATION.SAT,),
    "cryptanalysis": (MO.CRYPTANALYSIS.DIFFERENTIAL,),
    "granularity": (MO.GRANULARITY.BITWISE,),
}

milp_bit_sb_domains = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": (MO.GRANULARITY.BITWISE,),
    "cryptanalysis": tuple(MO.CRYPTANALYSIS),
    "sbox_modeling": (
        MO.SBOX_MODELING.DISTORTED_BALL,
        MO.SBOX_MODELING.CONVEX_HULL,
        MO.SBOX_MODELING.LOGICAL_COND,
        MO.SBOX_MODELING.LOGICAL_COND_ESPRESSO,
    ),
}

milp_word_sb_domains = {
    "optimization": (MO.OPTIMIZATION.MILP,),
    "granularity": (MO.GRANULARITY.WORDWISE,),
    "cryptanalysis": (MO.CRYPTANALYSIS.DIFFERENTIAL,),
}


# ----------------------------------------------------------------- *)

# lambda: LinearLayer_CVL( binmatrix, name="Linear Layer", branch_number_linear=4, branch_number_differential=4,),
# lambda: SBox_CVL(PRESENT, name="SBox"),


def concat(*tuples, iterable=None):
    if iterable is not None:
        return tuple(itertools.chain.from_iterable(iterable))

    return tuple(itertools.chain(tuples))


def append_shared_opts(v: dict):
    return {
        **v,
        "sat_solver": MO.SOLVER.CRYPTOMINISAT,
        "milp_solver": MO.SOLVER.SCIP,
        "logic_minimizer": MO.SOLVER.ESPRESSO,
    }


def product_opts(domains):
    return tuple(
        append_shared_opts(dict(zip(domains, values)))  # noqa: B905
        for values in itertools.product(*domains.values())
    )


GENERIC_SAT = product_opts(sat_domains)
GENERIC_MILP = product_opts(milp_domains)
GENERIC = sum((product_opts(domains) for domains in generic_domains), start=())

GENERIC_NOANA_MILP = product_opts(ana_indep_domains_milp)
GENERIC_NOANA_SAT = product_opts(ana_indep_domains_sat)
GENERIC_NOANA = GENERIC_NOANA_SAT + GENERIC_NOANA_MILP

LL_BIT_MILP = product_opts(milp_bit_ll_domains)
LL_WORD_MILP = product_opts(milp_word_ll_domains)
LL_MILP = LL_BIT_MILP + LL_WORD_MILP
LL_SAT = product_opts(sat_ll_domains)
LL_OPTS = LL_MILP + LL_SAT

SB_BIT_MILP = tuple(
    filter(
        lambda opts: (
            opts["cryptanalysis"] != MO.CRYPTANALYSIS.LINEAR
            or opts["sbox_modeling"] != MO.SBOX_MODELING.DISTORTED_BALL
        ),
        product_opts(milp_bit_sb_domains),
    )
)

#
# vvvv benched, until the combo of LINEAR + DISTORTED_BALL is fixed
# SB_WORD_MILP = product_opts(milp_word_sb_domains)
SB_WORD_MILP = tuple(
    filter(
        lambda opts: (
            opts["cryptanalysis"] != MO.CRYPTANALYSIS.LINEAR
            or opts["sbox_modeling"] != MO.SBOX_MODELING.DISTORTED_BALL
        ),
        product_opts(milp_word_sb_domains),
    )
)
SB_MILP = SB_BIT_MILP + SB_WORD_MILP
SB_SAT = product_opts(sat_sb_domains)
SB_OPTS = SB_MILP + SB_SAT
ROT_AND_OPTS = product_opts(rotand_lin_domains) + product_opts(rotand_diff_domains)


@dataclass
class VerifyUnit:
    constructor: Callable[[Any], [Component]]
    constructor_args: dict = field(default_factory=dict)
    options: dict = field(default_factory=dict)

    def __hash__(self):
        return hash(
            self.constructor, tuple(self.constructor_args.items()), tuple(*self.options)
        )


# probs just export of everything in json.
#
# For testing, should be normalised
# to some standard
@dataclass
class VerifyResult:
    model: dict
    objective: dict


def normalise_clauses(model):
    return sorted((sorted(clause), x, z) for clause, x, z in model)


def get_shape_fn(shape):
    return f"binmatrix.{'.'.join(str(s) for s in shape)}"


def get_linear(n=8, wordsize_divisor=0):

    I = identity_matrix(GF(2), 8)  # noqa: E741

    mul2 = matrix(
        GF(2),
        [
            [0, 1, 0, 0, 0, 0, 0, 0],
            [0, 0, 1, 0, 0, 0, 0, 0],
            [0, 0, 0, 1, 0, 0, 0, 0],
            [1, 0, 0, 0, 1, 0, 0, 0],
            [1, 0, 0, 0, 0, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 1, 0],
            [1, 0, 0, 0, 0, 0, 0, 1],
            [1, 0, 0, 0, 0, 0, 0, 0],
        ],
    )
    mul3 = mul2 + I
    arr = [
        [mul2, mul3, I, I],
        [I, mul2, mul3, I],
        [I, I, mul2, mul3],
        [mul3, I, I, mul2],
    ]
    ll = LinearLayer_CVL(
        block_matrix(GF(2), arr, subdivide=False),
        branch_number_differential=5,
        branch_number_linear=5,
        name="LinearLayer",
    )
    ll.wordsize = ll.input_length >> wordsize_divisor
    return ll


def get_c(n=8, const=5, wordsize_divisor=0):
    c = C_CVL(n, const, name="C")
    c.wordsize = n >> wordsize_divisor
    return c


def get_constxor(n=8, wordsize_divisor=0):
    c = ConstXOR_CVL(n, 5, name="Const")
    c.wordsize = c.input_length >> wordsize_divisor
    return c


def _get_rndperm(n=8, wordsize_divisor=0):
    # import numpy as np

    ## an idiot wanted to run a verification test with random inputs :)
    # return np.random.permutation(tuple(range(n))).astype(int).tolist()
    return [4, 7, 1, 5, 10, 0, 12, 9, 11, 13, 15, 14, 6, 2, 8, 3]


def get_permutelayer(n=8, wordsize_divisor=0, word_coarsness=None):
    word_coarsness = n if word_coarsness is None else word_coarsness
    c = PermuteLayer_CVL(
        _get_rndperm(n), name="Permute", word_coarseness=word_coarsness
    )
    c.wordsize = n >> wordsize_divisor
    return c


def get_i(n=8, wordsize_divisor=0):
    c = I_CVL(n, name="Identity")
    c.wordsize = n >> wordsize_divisor
    return c


def get_xor(n=8, wordsize_divisor=0):
    c = XOR_CVL(n, name="XOR")
    c.wordsize = n >> wordsize_divisor
    return c


def get_and(n=8, wordsize_divisor=0):
    c = AND_CVL(n, name="AND")
    c.wordsize = n >> wordsize_divisor
    return c


def get_modadd(n=8, wordsize_divisor=0):
    c = ModAdd_CVL(n, name="ModAdd")
    c.wordsize = n >> wordsize_divisor
    return c


def get_rot_and(n=8, wordsize_divisor=0):
    c = ROT_AND_CVL(n, 1, name="Rotate-AND")
    c.wordsize = c.input_length >> wordsize_divisor
    return c


def get_sbox(n=16, wordsize_divisor=0):
    c = SBox_CVL(
        SBox([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]), name="S-Box"
    )
    # c = SBox_CVL(GIFT, name="S-Box")
    c.wordsize = c.S.input_size() >> wordsize_divisor
    return c


@singledispatch
def get_component(comp: Component, *args, **kwargs) -> Component:
    raise NotImplementedError("constructor found for the component type")


def _tmp(f, c: Component, *ag, **kw):
    return f(*ag, **kw)


GET_COMPONENTS_ = {
    AND_CVL: partial(_tmp, get_and),
    XOR_CVL: partial(_tmp, get_xor),
    C_CVL: partial(_tmp, get_c),
    ConstXOR_CVL: partial(_tmp, get_constxor),
    I_CVL: partial(_tmp, get_i),
    ModAdd_CVL: partial(_tmp, get_modadd),
    PermuteLayer_CVL: partial(_tmp, get_permutelayer),
    ROT_AND_CVL: partial(_tmp, get_rot_and),
    LinearLayer_CVL: partial(_tmp, get_linear),
    SBox_CVL: partial(_tmp, get_sbox),
}

GET_COMPONENTS = {
    AND_CVL: get_and,
    XOR_CVL: get_xor,
    C_CVL: get_c,
    ConstXOR_CVL: get_constxor,
    I_CVL: get_i,
    ModAdd_CVL: get_modadd,
    PermuteLayer_CVL: get_permutelayer,
    ROT_AND_CVL: get_rot_and,
    LinearLayer_CVL: get_linear,
    SBox_CVL: get_sbox,
}


WORD = 8
HWORD = WORD // 2
MOS = (
    VerifyUnit(constructor=get_c, options=GENERIC),
    VerifyUnit(
        constructor=get_c,
        constructor_args=dict(wordsize_divisor=1),  # noqa: C408
        options=GENERIC,
    ),
    VerifyUnit(constructor=get_i, options=GENERIC_NOANA),
    VerifyUnit(
        constructor=get_i,
        constructor_args=dict(wordsize_divisor=1),  # noqa: C408
        options=GENERIC_NOANA,
    ),
    VerifyUnit(
        constructor=get_constxor,
        constructor_args=dict(wordsize_divisor=1),  # noqa: C408
        options=GENERIC_NOANA,
    ),
    VerifyUnit(
        constructor=get_constxor,
        options=GENERIC_NOANA,
    ),
    VerifyUnit(constructor=get_xor, options=GENERIC),
    VerifyUnit(
        constructor=get_xor,
        constructor_args=dict(wordsize_divisor=1),  # noqa: C408
        options=GENERIC,
    ),
    VerifyUnit(constructor=get_modadd, options=GENERIC_SAT),
    VerifyUnit(
        constructor=get_linear,
        constructor_args=dict(wordsize_divisor=1),  # noqa: C408
        options=LL_OPTS,
    ),
    VerifyUnit(constructor=get_linear, options=LL_OPTS),
    VerifyUnit(constructor=get_permutelayer, options=GENERIC_NOANA),
    VerifyUnit(
        constructor=get_permutelayer,
        constructor_args=dict(n=8, word_coarsness=1),  # noqa: C408
        options=LL_WORD_MILP,
    ),
    VerifyUnit(constructor=get_sbox, options=SB_OPTS),
    VerifyUnit(constructor=get_and, options=SB_SAT),
    VerifyUnit(constructor=get_rot_and, options=ROT_AND_OPTS),
)
