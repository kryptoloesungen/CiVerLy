r"""
Component class of CiVerLy.

``Component`` implements the fundamental components of a ``Cipher``, ranging
from the linear layer (``LinearLayer_CVL``) over to SBoxes (``SBox_CVL``) and
modular additions (``ModAdd_CVL``). Calling the ``Component`` performs the
corresponding evaluation (e.g. calling ``SBox_CVL`` performs a table lookup of
the SBox with which the component is initialized).
"""

import json
import time
import zlib
from abc import ABC, abstractmethod
from collections.abc import Iterable
from math import ceil, gcd, log2

from sage.combinat.permutation import Permutation
from sage.crypto.sbox import SBox
from sage.geometry.polyhedron.constructor import Polyhedron
from sage.matrix.constructor import Matrix as matrix
from sage.matrix.special import block_matrix, identity_matrix
from sage.modules.free_module_element import vector
from sage.modules.vector_mod2_dense import Vector_mod2_dense
from sage.rings.finite_rings.finite_field_constructor import GF
from sage.rings.integer_ring import ZZ
from sage.structure.element import Matrix as matrix_type

from civerly.distorted_balls import distorted_balls
from civerly.model_options import (
    CRYPTANALYSIS,
    GRANULARITY,
    LINEAR_LAYER_MODELING,
    OPTIMIZATION,
    SBOX_MODELING,
    InvalidModelOptionError,
)
from civerly.problem import MILP_CVL, SAT_CVL, Problem_CVL
from civerly.util import (
    hw,
    hw_tau,
    int_to_vec,
    list_of_predecessor_vector_indices,
    reduction_algorithm_ST17,
    suppress_output,
    translate_sat_clause,
    vec_to_int,
)


class Component(ABC):
    r"""
    Implement the basic structure of all components.

    .. WARNING::
        This component can and **should not be instantiated**. It is rather a
        superclass of each of the proper components such as SBoxes, XOR, etc.

    EXAMPLES::

        sage: from civerly.component import Component
        sage: comp = Component(16, 16)
        Traceback (most recent call last):
        ...
        TypeError: Can't instantiate abstract class Component...

    .. admonition:: For future development

        The ``Component`` class dictates what methods any subclass should
        implement. In order for a class to be a functional ``Component``
        subclass, it needs implement the following (besides inheriting from
        ``Component``):

            - ``__init__()`` -- The init function must specify (implicitly or
              by taking parameters) the in- and output length of the component.
            - ``eval()`` -- Any Component should be possible to evaluate, in
              order to test the correctness of the implementation with test
              vectors. ``eval()`` should accept a bit array as input and should
              return a bit array on the output as well.
            - ``__repr__()`` -- Not necessary to implement, but convenient.
              When printing the component, a meaningful string should be
              returned, such as "LL(16 -> 32)" for a linear layer going from a
              16-bit input to a 32-bit output.
            - ``_model_milp()`` -- Each component must specify how to be
              modeled with MILP (if at all).
            - ``_model_sat()`` -- Each component must specify how to be modeled
              with SAT (if at all).
    """

    def __init__(self, input_length, output_length, name=None):
        r"""
        Initialize abstract ``Component`` class.

        INPUT:
            - ``input_length`` -- integer; Represents the number of bits going
              into the component
            - ``output_length`` -- integer; Represents the number of bits going
              out of the component
            - ``name`` -- string; The component name for easier identification
              (optional)
        """
        if name is not None:
            self.__name = name
        else:
            self.__name = "Unnamed Component"
        self.__input_length = input_length
        self.__output_length = output_length
        self.results = []

        # attribute to keep timing information (in seconds)
        self._model_time = None

        # [mtvkn@wlog-working]
        # replacing sum_arr_* with just objective and a dummy ctx
        #
        # The dummy is required for the properties `.milp` and `.sat` to return
        # a placeholder if we haven't run the modeling yet and the user invokes
        # either method
        #
        # .model should overwrite it anyway
        from .modeling.core import EncodingContext

        self.objective = []
        self.ctx = EncodingContext(
            model=None, IN=(), OUT=(), options=None, objective=self.objective
        )

    def __call__(self, x):
        r"""Evaluate this component."""
        return self.eval(x)

    # [mtvkn@wlog-working]
    # we are going with "you will only model for one type of optimisation
    # at a time" approach. The model / ctx will be replaced each time
    #
    # ( the older version could hypothetically have both .milp and .sat computed and stored )
    @property
    def milp(self):
        return self.ctx.model

    @property
    def sat(self):
        return self.ctx.model

    @property
    def input_length(self):
        r"""The length of the input in bits."""
        return self.__input_length

    @property
    def output_length(self):
        r"""The length of the output in bits."""
        return self.__output_length

    @property
    def name(self):
        r"""The name used to describe this component."""
        return self.__name

    @property
    def model_time(self):
        r"""Return the time it took to model ``self`` (in seconds)."""
        return self._model_time

    @abstractmethod
    def eval(self, x):
        r"""Evaluate this component."""
        pass

    def __repr__(self):
        r"""Describe this component."""
        return self.name

    def model(self, model_options, *args, **kwargs):
        r"""Model this component.

        This method merely relays ``model_options`` to an appropriate
        subroutine.

        [mtvkn@wlog-working]
        [REFACTORED]

        """

        from . import modeling
        from .modeling import milp, sat

        # CHECKED = (I_CVL,)
        # if not isinstance(self, CHECKED):
        #     return self._model(model_options)

        get_context = None
        match model_options.optimization:
            case OPTIMIZATION.MILP:
                get_context = milp.core.get_context
            case OPTIMIZATION.SAT:
                get_context = sat.core.get_context

        start_time = time.perf_counter()
        self.ctx = get_context(self, model_options)
        modeling.core.encode(self, self.ctx)
        self._model_time = time.perf_counter() - start_time

        # store the context and return the model
        self.objective = self.ctx.objective
        return self.ctx.model

    def _copy_over_dictionaries_recursively(self, prev, model_options):
        return

    def _to_tikz(self, _comps=None):
        r"""Generate TikZ code for this component."""
        return ""

    def __eq__(self, other):
        r"""Check if ``self`` and ``other`` are the same."""
        if type(self) is type(other):
            return hash(self) == hash(other)
        return False

    def __lt__(self, other):
        r"""
        Compare ``self`` and ``other`` by their name,
        if both are components.
        """
        if isinstance(other, Component):
            return self.name < other.name
        return True

    def __gt__(self, other):
        r"""
        Compare ``self`` and ``other`` by their name,
        if both are components.
        """
        if isinstance(other, Component):
            return self.name > other.name
        return False

    def __hash__(self):
        r"""Compute the hash of this component."""
        liste = []
        for key, value in self.__dict__.items():
            if isinstance(value, (bool, str, Problem_CVL)) or any(
                word in key
                for word in ["wordsize", "milp", "sat", "MILP", "SAT", "_model_time"]
            ):
                continue
            elif isinstance(value, matrix_type):
                liste.append((key, tuple([tuple(v) for v in value])))
            elif isinstance(value, (Iterable, Vector_mod2_dense)):
                liste.append((key, tuple(value)))
            else:
                liste.append((key, value))
        return hash(tuple(liste))


class I_CVL(Component):
    r"""
    The identity component. It maps any input vector :math:`x` to :math:`x`
    itself, given that :math:`x` has the correct size (``input_length``).
    """

    def __init__(self, input_length, name=None):
        r"""
        Initialize the identity component.

        INPUT:

            - ``input_length`` -- integer; The block size of the identity component.
              Since ``input_length == output_length`` in this case, it is not necessary to
              pass the output_length as a separate parameter.
            - ``name`` -- string; The component name for easier identification (optional)

        OUTPUT: An instantiated ``I_CVL`` object.

        EXAMPLES::

            sage: from civerly.util import int_to_vec, vec_to_int
            sage: from civerly.component import I_CVL
            sage: identity = I_CVL(16)
            sage: hex(vec_to_int(identity(int_to_vec(0x1f2,16))))
            '0x1f2'
            sage: int_to_vec(0x1929ab6, 16)
            Traceback (most recent call last):
            ...
            ValueError: Input size of 26385078 too large (can at most be 65536)

        TESTS::

            sage: from civerly.component import I_CVL
            sage: from civerly.model_options import *
            sage: model_options = MODEL_OPTIONS(
            ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:   optimization=OPTIMIZATION.MILP,
            ....:   granularity=GRANULARITY.BITWISE)
            sage: I_CVL(4).model(model_options)
            Boolean Program (no objective, 8 variables, 4 constraints)
            sage: model_options = MODEL_OPTIONS(
            ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:   optimization=OPTIMIZATION.SAT,
            ....:   granularity=GRANULARITY.BITWISE)
            sage: model = I_CVL(4).model(model_options)
            sage: (model.nvars(), len(model.clauses()))
            (8, 8)
        """
        super().__init__(input_length, input_length, name=name)

    def eval(self, x):
        r"""Evaluate the output ``I_CVL(x) = x``."""
        assert len(x) == self.input_length, (
            f"Wrong input size {len(x)}, must be {self.input_length}"
        )
        return x

    def __repr__(self):
        r"""Describe this component."""
        if self.name is not None:
            return self.name
        return f"Identity({self.input_length})"

    def _to_dict(self):
        return {
            "type": "I_CVL",
            "name": self.name,
            "input_length": int(self.input_length),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["input_length"], name=d.get("name"))

    def __model_milp(self, model_options):
        r"""
        Model this component in MILP.

        ``I_CVL`` is trivial to model, the input should be equal to the output.
        """

    def __model_sat(self, model_options):
        r"""
        Model this component in SAT.

        ``I_CVL`` is trivial to model, the input should be equal to the output.
        """


class C_CVL(Component):
    r"""
    .. NOTE::
        In most of the cases, it might be easier to use ``ConstXOR_CVL``
        instead of this.

    The constant component. Used e.g. for implementing round constant addition
    in ciphers. This is a special component, as it doesn't need an input and
    generates output itself. Furthermore, evaluating this component ignores
    the input and outputs just the set constant.

    INPUT:

        - ``output_length`` -- integer; The block size of the component.
          ``input_length`` is not a parameter since this component does not
          need inputs in the Cipher graph.
        - ``const`` -- integer; The constant which the component should output
          upon evaluation.
        - ``name`` -- string; The component name for easier identification
          (optional).

    OUTPUT: A constant component initialized with ``const``.
    """

    def __init__(self, output_length, const, name=None):
        super().__init__(0, output_length, name=name)
        self.__const = const

    @property
    def const(self):
        return self.__const

    def eval(self, x=None):
        return int_to_vec(self.const, self.output_length)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"Constant({self.output_length})"

    def _to_dict(self):
        return {
            "type": "C_CVL",
            "name": self.name,
            "output_length": int(self.output_length),
            "const": int(self.const),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["output_length"], d["const"], name=d.get("name"))


class RK_CVL(C_CVL):
    r"""
    .. NOTE::
        In most of the cases, it might be easier to use ``RoundkeyXOR_CVL``
        instead of this.

    The round-key component. Acts very similarly to ``C_CVL``, with the
    difference that the ``const`` value is allowed to be changed after
    instantiation. This allows for using test vectors with non-zero round keys,
    while treating the key schedules functionality as a blackbox.

    INPUT:

        - ``output_length`` -- integer; The block size of the
          component. ``input_length`` is not a parameter since this component
          does not need inputs in the Cipher graph.
        - ``const`` -- integer; The constant which the component should output
          upon evaluation.
        - ``name`` -- string; The component name for easier identification
          (optional).

    OUTPUT: A round-key component initialized with ``const``.
    """

    def __init__(self, output_length, const, name=None):
        super().__init__(output_length, const, name=name)

    @property
    def const(self):
        return super().const

    @const.setter
    def const(self, value):
        # Setter in order to be able to change the RK value
        self._C_CVL__const = value

    def eval(self, x=None):
        return int_to_vec(self.const, self.output_length)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"Roundkey({self.output_length})"

    def _to_dict(self):
        return {
            "type": "RK_CVL",
            "name": self.name,
            "output_length": int(self.output_length),
            "const": int(self.const),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["output_length"], d["const"], name=d.get("name"))


class ConstXOR_CVL(Component):
    r"""
    The ``ConstXOR_CVL`` component. Used for an easier implementation of round
    constant addition in ciphers instead of using ``C_CVL`` and ``XOR_CVL``
    separately.

    INPUT:

        - ``output_length`` -- integer; The block size of the component.
        - ``const`` -- integer; The constant which the component should output
          upon evaluation.
        - ``name`` -- string; The component name for easier identification
          (optional).

    OUTPUT: A ``ConstXOR_CVL`` component initialized with ``const``, which is
    immutable.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import ConstXOR_CVL
        sage: constxor = ConstXOR_CVL(32, 0x11112222)
        sage: hex(vec_to_int(constxor(int_to_vec(0xababcdcd,32))))
        '0xbabaefef'
        sage: constxor.const = 0x1019b214
        Traceback (most recent call last):
        ...
        AttributeError: ...

    TESTS::

        sage: from civerly.model_options import *
        sage: from civerly.solvers import *
        sage: from civerly.component import ConstXOR_CVL
        sage: constxor = ConstXOR_CVL(32, 0x11112222)
        sage: model_options = MODEL_OPTIONS(
        ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
        ....:   optimization=OPTIMIZATION.MILP,
        ....:   granularity=GRANULARITY.BITWISE)
        sage: constxor.model(model_options)
        Boolean Program (no objective, 64 variables, 32 constraints)
        sage: model_options = MODEL_OPTIONS(
        ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
        ....:   optimization=OPTIMIZATION.SAT,
        ....:   granularity=GRANULARITY.BITWISE)
        sage: model = constxor.model(model_options)
        sage: (model.nvars(), len(model.clauses()))
        (64, 64)


    """

    def __init__(self, output_length, const, name=None):
        super().__init__(output_length, output_length, name=name)
        self.__const = const

    @property
    def const(self):
        return self.__const

    def eval(self, x):
        return x + int_to_vec(self.const, self.output_length)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"ConstantXOR({self.output_length})"

    def _to_dict(self):
        return {
            "type": "ConstXOR_CVL",
            "name": self.name,
            "output_length": int(self.output_length),
            "const": int(self.const),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["output_length"], d["const"], name=d.get("name"))


class RoundkeyXOR_CVL(ConstXOR_CVL):
    r"""
    The ``RoundkeyXOR_CVL`` component. Used for an easier implementation of
    round constant addition in ciphers instead of using ``C_CVL`` and
    ``XOR_CVL`` separately. Acts very similarly to the ``ConstXOR_CVL``
    component, with the difference that the ``const`` value is allowed to be
    changed after instantiation. This allows for using test vectors with
    non-zero round keys, while treating the key schedules functionality as a
    blackbox.

    INPUT:

        - ``output_length`` -- integer; The block size of the component.

        - ``const`` -- integer; The constant which the component should output
          upon evaluation.

        - ``name`` -- string; The component name for easier identification
          (optional)

    OUTPUT: A ``RoundkeyXOR_CVL`` component initialized with ``const``.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import RoundkeyXOR_CVL
        sage: roundkeyxor = RoundkeyXOR_CVL(32, 0x11112222)
        sage: hex(vec_to_int(roundkeyxor(int_to_vec(0xababcdcd,32))))
        '0xbabaefef'
        sage: roundkeyxor.const = 0x1019b214
        sage: hex(vec_to_int(roundkeyxor(int_to_vec(0xababcdcd,32))))
        '0xbbb27fd9'
    """

    def __init__(self, output_length, const, name=None):
        super().__init__(output_length, const, name=name)

    @property
    def const(self):
        return super().const

    @const.setter
    def const(self, value):
        r"""
        Setter in order to be able to change the RK value
        """
        self._ConstXOR_CVL__const = value

    def eval(self, x):
        return super().eval(x)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"RoundkeyXOR({self.output_length})"

    def _to_dict(self):
        return {
            "type": "RoundkeyXOR_CVL",
            "name": self.name,
            "output_length": int(self.output_length),
            "const": int(self.const),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["output_length"], d["const"], name=d.get("name"))


class XOR_CVL(Component):
    r"""
    The ``XOR_CVL`` component. Accepts the vector :math:`x||y` and returns
    :math:`x \oplus y`.

    INPUT:

        - ``word_length`` -- integer; Determines the word length. The
          evaluation map will map an input of size :math:`2 \cdot`
          ``word_length`` to an output of length ``word_length``.
        - ``name`` -- string; The component name for easier identification
          (optional)

    OUTPUT: An ``XOR_CVL`` instance of length ``word_length``.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import XOR_CVL
        sage: xor_component = XOR_CVL(32)
        sage: hex(vec_to_int(xor_component(int_to_vec(
        ....:   0x11111111_12121212, 64
        ....: ))))
        '0x3030303'
    """

    def __init__(self, word_length, name=None):
        super().__init__(2 * word_length, word_length, name=name)
        self.__word_length = word_length

    def eval(self, x):
        # Accept a vector of length 2n ``x||y``, and return ``x \oplus y``.
        A = vec_to_int(x[: self.word_length])
        B = vec_to_int(x[self.word_length :])
        return int_to_vec(A ^ B, self.word_length)

    @property
    def word_length(self):
        return self.__word_length

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"XOR({(self.word_length)})"

    def _to_dict(self):
        return {
            "type": "XOR_CVL",
            "name": self.name,
            "word_length": int(self.word_length),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["word_length"], name=d.get("name"))

    def __model_milp(self, model_options):
        """
        Models the XOR of two words by creating a MILP/SAT model of the
        feasibility region for the differential/linear transitions.

        INPUT:

            - ``model_options`` -- civerly.model_options.MODEL_OPTIONS Option
            specifying the model to generate (e.g. using MILP or SAT, linear
            or differential cryptanaylsis, bit-wise or word-wise modeling)

        OUTPUT: A MILP/SAT model
        """

    def __model_sat(self, model_options):
        """
        Models the XOR of two words by creating a MILP/SAT model of the
        feasibility region for the differential/linear transitions.

        INPUT:

            - ``model_options`` -- :class:`civerly.model_options.MODEL_OPTIONS`
              Option specifying the model to generate (e.g. using MILP or SAT,
              linear or differential cryptanaylsis,
              bit-wise or word-wise modeling).

        OUTPUT: A MILP/SAT model
        """


class ModAdd_CVL(Component):
    r"""
    Modular addition component. Accepts the vector :math:`x||y` and
    returns :math:`x \boxplus y`.

    INPUT:

        - ``word_length`` -- integer; Determines the word length.
          The evaluation map will map an input of size :math:`2 \cdot`
          ``word_length`` to an output of length ``word_length``.

        - ``name`` -- string; The component name for easier identification
          (optional).

    OUTPUT: An ``ModAdd_CVL`` instance of length ``word_length``.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import ModAdd_CVL
        sage: modadd_component = ModAdd_CVL(32)
        sage: hex(vec_to_int(modadd_component(
        ....:   int_to_vec(0x11111111_12121212, 64)
        ....: )))
        '0x23232323'
    """

    def __init__(self, word_length, name=None):
        super().__init__(2 * word_length, word_length, name=name)
        self.__word_length = word_length

    def eval(self, x):
        A = vec_to_int(x[: self.word_length])
        B = vec_to_int(x[self.word_length :])
        return int_to_vec((A + B) % (1 << self.word_length), self.word_length)

    @property
    def word_length(self):
        return self.__word_length

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"ModAdd({self.word_length})"

    def _to_dict(self):
        return {
            "type": "ModAdd_CVL",
            "name": self.name,
            "word_length": int(self.word_length),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["word_length"], name=d.get("name"))

    def _model_milp(self, model_options):
        raise InvalidModelOptionError(
            model_options.optimization, message="ModAdd_CVL is not supported in MILP"
        )

    def __model_sat(self, model_options):
        r"""
        Implementing the method from 'Nicky Mouha and Bart Preneel:
        Towards Finding Optimal Differential Characteristics for ARX:
        Application to Salsa20' (https://eprint.iacr.org/2013/328.pdf)

        A transition :math:`(\alpha, \beta) \rightarrow \gamma` is valid iff
        :math:`eq(\alpha \ll 1, \beta \ll 1, \gamma \ll 1) \land
        (\alpha \oplus \beta \oplus \gamma \oplus (\beta \ll 1)) = 0`,
        with :math:`eq(x,y,z) = (\bar{x} \oplus y) \land (\bar{x} \oplus z)`

        The corresponding weight of the differential is computed as follows:
        :math:`w(\alpha, \beta \rightarrow \gamma) =
        h^\ast(\overline{eq(\alpha, \beta, \gamma)})`

        """


class AND_CVL(Component):
    r"""
    ``AND_CVL`` component. Accepts the vector :math:`x||y` and returns :math:`x \& y`.

    INPUT:

        - ``word_length`` -- integer; Determines the word length.
          The evaluation map will map an input of size
          :math:`2 \cdot` ``word_length`` to an output of length
          ``word_length``.
        - ``name`` -- string; The component name for easier identification
          (optional)

    OUTPUT: An ``AND_CVL`` instance of length ``word_length``.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import AND_CVL
        sage: and_component = AND_CVL(32)
        sage: hex(vec_to_int(and_component(
        ....:   int_to_vec(0x11111111_12121212,64)
        ....: )))
        '0x10101010'
    """

    def __init__(self, word_length, name=None):
        super().__init__(2 * word_length, word_length, name=name)
        self.__word_length = word_length

    def eval(self, x):
        # Accepts a vector of length 2n ``x||y``, and returns ``x & y``.
        A = vec_to_int(x[: self.word_length])
        B = vec_to_int(x[self.word_length :])
        return int_to_vec(A & B, self.word_length)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"And({self.word_length})"

    def _to_dict(self):
        return {
            "type": "AND_CVL",
            "name": self.name,
            "word_length": int(self.word_length),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["word_length"], name=d.get("name"))

    @property
    def word_length(self):
        return self.__word_length

    def __model_sat(self, model_options):
        r"""
        Treat the ``AND_CVL`` component as ``word_length`` many SBoxes with
        2 input bits and 1 output bit. In most cases this is a wrong
        assumption, which is why this modeling technique might yield incorrect
        results. The only case for which there exist a more accurate modeling
        is for inputs that are rotated (see https://eprint.iacr.org/2015/145).
        This is implemented in the dedicated class :class:`ROT_AND_CVL`.

        TESTS::

            sage: from civerly.component import AND_CVL
            sage: from civerly.model_options import *
            sage: from civerly.cipher import Cipher
            sage: from civerly.util import suppress_output
            sage: import tempfile
            sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - cryptominisat  # optional - espresso
            ....:   results = []
            ....:   N = 10
            ....:   for n in range(1, N+1):
            ....:     cipher = Cipher(2*n, n, name="and-doctest")
            ....:     node = cipher.add_subcipher(
            ....:         AND_CVL(n, name="and"),
            ....:         [(cipher.IN, (i, i)) for i in range(2*n)]
            ....:     )
            ....:     cipher.add_output([(node, (i, i)) for i in range(n)])
            ....:     model_options = MODEL_OPTIONS(
            ....:         cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:         optimization=OPTIMIZATION.SAT,
            ....:         granularity=GRANULARITY.BITWISE,
            ....:         sbox_modeling=SBOX_MODELING.LOGICAL_COND_ESPRESSO,
            ....:         sat_solver=SOLVER.CRYPTOMINISAT,
            ....:         logic_minimizer=SOLVER.ESPRESSO,
            ....:         path=Path(tmpdir))
            ....:     with suppress_output():
            ....:       result = cipher.analyse(model_options)
            ....:     results.append(result)
            ....:   print(results == [1]*N)
            True


        """


class LinearLayer_CVL(Component):
    r"""
    The bitwise linear-layer component ``LinearLayer_CVL``.
    The main initialization parameter for the linear layer is the
    ``binary_matrix``. This describes the exact functionality as well as the
    ``input_length`` and ``output_length``, via its dimensions.

    INPUT:

        - ``binary_matrix`` -- A SageMath binary matrix; The binary matrix
          describing the components functionality.

        - ``branch_number_differential`` -- integer (optional); Specifies the
          differential branch number of the ``LinearLayer_CVL``. Must be
          specified to perform branch number based modeling for differential
          cryptanalysis. The branch number is understood wordwise.

        - ``branch_number_linear`` -- integer (optional); Specifies the linear
          branch number of the ``LinearLayer_CVL``. Must be specified to perform
          branch number based modeling for linear cryptanalysis. The branch
          number is understood wordwise.

        - ``name`` -- string (optional); Specifies the component name.

    OUTPUT: A ``LinearLayer_CVL`` component, which acts as a linear layer
    transforming bits.

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import LinearLayer_CVL
        sage: binmatrix = random_matrix(GF(2), 16)
        sage: while binmatrix.det() == 0: binmatrix = random_matrix(GF(2), 16)
        sage: linearlayer = LinearLayer_CVL(binmatrix)
        sage: hex(vec_to_int(linearlayer(int_to_vec(0xabcd, 16)))) # random
        '0x37c1'

    .. SEEALSO::
        - More on binary matrices:
          ``sage.matrix.matrix_mod2_dense.Matrix_mod2_dense``
    """

    def __init__(
        self,
        binary_matrix,
        branch_number_differential=None,
        branch_number_linear=None,
        name=None,
    ):
        super().__init__(
            input_length=binary_matrix.ncols(),
            output_length=binary_matrix.nrows(),
            name=name,
        )
        self.__branch_number_differential = branch_number_differential
        self.__branch_number_linear = branch_number_linear
        self.__binary_matrix = binary_matrix

    def eval(self, x):
        r"""
        Evaluating the ``LinearLayer_CVL`` component performs x --> Mx,
        i.e. it performs multiplication from the right.

        INPUT:

            - ``x`` -- Iterable; Describing the bit array of the input value.

        OUTPUT: The image of ``input_value`` under the transformation of
        ``binary_matrix``.
        """
        if not isinstance(x, (Iterable, Vector_mod2_dense)):
            raise TypeError(f"input is of type {type(x)}, should be Iterable.")

        return self.binary_matrix * x

    @property
    def binary_matrix(self):
        r"""
        Return the ``binary_matrix`` of ``self``.
        """
        return self.__binary_matrix

    @property
    def branch_number_differential(self):
        r"""
        Return the ``branch_number_differential`` of ``self``.

        This branch number is not computed, but simply accepted as an optional
        argument upon initialization.
        """
        return self.__branch_number_differential

    @property
    def branch_number_linear(self):
        r"""
        Return the ``branch_number_linear`` of ``self``.

        This branch number is not computed, but simply accepted as an optional
        argument upon initialization.
        """
        return self.__branch_number_linear

    def __repr__(self) -> str:
        if self.name is not None:
            return self.name
        return f"LL({self.input_length} -> {self.output_length})"

    def _to_dict(self):
        def _int_or_none(x):
            return int(x) if x is not None else None

        return {
            "type": "LinearLayer_CVL",
            "name": self.name,
            "binary_matrix": [
                [int(x) for x in row] for row in self.binary_matrix.rows()
            ],
            "branch_number_differential": _int_or_none(self.branch_number_differential),
            "branch_number_linear": _int_or_none(self.branch_number_linear),
        }

    @classmethod
    def _from_dict(cls, d):
        from sage.matrix.constructor import Matrix as matrix

        mat = matrix(GF(2), d["binary_matrix"])
        return cls(
            mat,
            branch_number_differential=d["branch_number_differential"],
            branch_number_linear=d["branch_number_linear"],
            name=d.get("name"),
        )

    def inv(self):
        r"""Create the inverse of the current instance."""
        return LinearLayer_CVL(
            binary_matrix=self.binary_matrix.inverse(), name=self.name
        )

    def _milp_bitwise(self, model_options):
        r"""
        Bitwise LinearLayer modeling, by modeling each XOR. Using one of the
        following modeling techniques:

        - The standard Convex Hull modeling method.

        - Method using additional dummy variables.

        INPUT:

            - ``model_options`` -- see
              :class:`civerly.model_options.MODEL_OPTIONS`

        OUTPUT: An object ``MILP_CVL``, describing ``self``
        as a MILP.


        .. WARNING::
            The first method needs :math:`2^m` steps where :math:`m` is the
            highest Hamming weight over the rows of the binary matrix
            describing the linear layer. That is, this method is infeasible for
            large and dense linear layers.
        """

    def _milp_wordwise(self, model_options):
        r"""
        Implementing ``Generalized Word-wise MILP modeling`` technique and
        branch-number-based modeling of linear layers.

        INPUT:

            - ``model_options`` -- see
              :class:`civerly.model_options.MODEL_OPTIONS`

        OUTPUT: An object ``MILP_CVL``, describing ``self``
        as a MILP.
        """

    def _sat_bitwise(self, model_options):
        r"""
        Implementing the methods in SWW21 (see https://eprint.iacr.org/2021/213,
        section 2.3.1).

        TESTS::

            sage: from civerly.cipher import Cipher
            sage: from civerly.component import LinearLayer_CVL
            sage: from civerly.model_options import *
            sage: import tempfile
            sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - cryptominisat
            ....:   arr = [
            ....:     [1, 0, 0, 0],
            ....:     [0, 1, 0, 0],
            ....:     [0, 0, 1, 0],
            ....:     [0, 0, 0, 1],
            ....:     [0, 0, 0, 1],
            ....:     [0, 0, 1, 0],
            ....:     [0, 1, 0, 0],
            ....:     [1, 0, 0, 0]
            ....:   ]
            ....:   linearlayer = LinearLayer_CVL(matrix(GF(2), 8, 4, arr))
            ....:   model_options = MODEL_OPTIONS(
            ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:     optimization=OPTIMIZATION.SAT,
            ....:     granularity=GRANULARITY.BITWISE,
            ....:     linear_layer_modeling=LINEAR_LAYER_MODELING.EXCLUDE_ODD,
            ....:     sat_solver=SOLVER.CRYPTOMINISAT,
            ....:     path=Path(tmpdir))
            ....:   cipher = Cipher(4, 8, name="LL-doctest")
            ....:   node = cipher.add_subcipher(
            ....:     linearlayer, [(cipher.IN, (i, i)) for i in range(4)]
            ....:   )
            ....:   cipher.add_output([(node, (i, i)) for i in range(8)])
            ....:   cipher.analyse(model_options)
            48 variables and 89 clauses were written to '...'
            0
            sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - cryptominisat
            ....:   arr = [
            ....:     [0, 0, 1, 1],
            ....:     [1, 0, 1, 1],
            ....:     [0, 1, 0, 0],
            ....:     [1, 1, 1, 0],
            ....:     [1, 1, 0, 0],
            ....:     [0, 0, 0, 0],
            ....:     [0, 1, 0, 0],
            ....:     [1, 0, 1, 1]
            ....:   ]
            ....:   mat = matrix(GF(2), 8, 4, arr)
            ....:   linearlayer = LinearLayer_CVL(mat, name=f"L(4 -> 8)")
            ....:   cipher = Cipher(4, 8, name="LL-doctest")
            ....:   node = cipher.add_subcipher(
            ....:     linearlayer, [(cipher.IN, (i, i)) for i in range(4)])
            ....:   cipher.add_output([(node, (i, i)) for i in range(8)])
            ....:   cipher.analyse(model_options)
            48 variables and 110 clauses were written to '...'
            0
        """


class PermuteLayer_CVL(LinearLayer_CVL):
    """
    The ``PermuteLayer_CVL`` class, accepting a permutation in form of a python
    list and converting it into the corresponding ``binary_matrix``,
    such that most of the functionality (except modeling) is inherited by
    ``LinearLayer_CVL``.

    INPUT:

        - ``perm`` -- list; Defines the permutation using the standard
          notation.

        - ``word_coarseness`` -- integer (optional); Specifies the size of the
          words on which the permutation should act on. For example, if set to
          1, a bit permutation is created; if set to 8, a byte permutation
          is created.

        - ``name`` -- string (optional); Specifies the component name.


    OUTPUT: A ``PermuteLayer_CVL`` component, which acts as a permutation on
    words of the size ``word_coarseness``.

    .. NOTE::
        ``perm`` starts its indexing at 0 (it is **not** a SageMath
        permutation).

    EXAMPLES::

        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import PermuteLayer_CVL
        sage: perm = PermuteLayer_CVL([1, 3, 2, 0])
        sage: vec_to_int(perm(int_to_vec(0x9, 4)))
        12
    """

    def __init__(self, perm, word_coarseness=1, name=None):
        # convert perm to binary_matrix
        arr = [[0 for _ in range(len(perm))] for _ in range(len(perm))]
        for i in range(len(perm)):
            arr[perm[i]][i] = identity_matrix(word_coarseness)
        binary_matrix = block_matrix(GF(2), arr, subdivide=False)
        super().__init__(
            binary_matrix,
            branch_number_differential=2,
            branch_number_linear=2,
            name=name,
        )
        self.__perm = perm
        self.__word_coarseness = word_coarseness

    @property
    def perm(self):
        return self.__perm

    @property
    def word_coarseness(self):
        return self.__word_coarseness

    def eval(self, x):
        return super().eval(x)

    def __repr__(self) -> str:
        if self.name is not None:
            return self.name
        return f"PL({self.input_length})"

    def _to_dict(self):
        return {
            "type": "PermuteLayer_CVL",
            "name": self.name,
            "perm": [int(x) for x in self.perm],
            "word_coarseness": int(self.word_coarseness),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["perm"], word_coarseness=d["word_coarseness"], name=d.get("name"))

    def inv(self):
        r"""
        Creates an inverse instance of ``self``.

        EXAMPLES::

            sage: from civerly.util import int_to_vec, vec_to_int
            sage: from civerly.component import PermuteLayer_CVL
            sage: perm = PermuteLayer_CVL([5, 4, 1, 0, 2, 3])
            sage: vec_to_int(perm(perm.inv()(int_to_vec(0x39, 6)))) == 0x39
            True
            sage: vec_to_int(perm.inv()(perm(int_to_vec(0x1c, 6)))) == 0x1c
            True

        """
        return PermuteLayer_CVL(
            perm=[q - 1 for q in Permutation([p + 1 for p in self.perm]).inverse()],
            word_coarseness=self.word_coarseness,
            name=self.name,
        )

    def __model_sat(self, model_options):
        r"""
        Generate the model for ``self``.

        INPUT:

            - ``model_options`` -- see
              :class:`civerly.model_options.MODEL_OPTIONS`

        OUTPUT: An object ``SAT_CVL``, describing ``self`` as a SAT.

        TESTS::

            sage: from civerly.model_options import *
            sage: from civerly.solvers import *
            sage: from civerly.component import PermuteLayer_CVL
            sage: perm = PermuteLayer_CVL([4, 3, 6, 1, 0, 2, 5, 7])
            sage: model_options = MODEL_OPTIONS(
            ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:   optimization=OPTIMIZATION.MILP,
            ....:   granularity=GRANULARITY.BITWISE)
            sage: perm.model(model_options)
            Boolean Program (no objective, 16 variables, 8 constraints)
            sage: model_options = MODEL_OPTIONS(
            ....:   cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:   optimization=OPTIMIZATION.SAT,
            ....:   granularity=GRANULARITY.BITWISE)
            sage: model = perm.model(model_options)
            sage: (model.nvars(), len(model.clauses()))
            (16, 16)

        """


class RotateLayer_CVL(PermuteLayer_CVL):
    r"""
    The ``RotateLayer_CVL`` class, accepting a rotation amount and translating
    it into the corresponding permutation, such that most of the functionality
    is inherited by ``PermuteLayer_CVL``.

    INPUT:

        - ``input_length`` -- integer; Determines the size of the rotation
          window.

        - ``r`` -- integer; Determines the rotation amount to the left, can
          be ``input_length`` at maximum.

        - ``word_coarseness`` -- integer (optional); Specifies the size of the
          words on which the rotation should act on. For example, if set to 1,
          bits will be rotated; if set to 8, each byte will be rotated

        - ``name`` -- string (optional); Specifies the component name.

    OUTPUT: A ``RotateLayer_CVL`` component, which acts as a rotation of words
    of the size ``word_coarseness``.

    .. NOTE::
        This layer rotates to the **left**, i.e. :math:`\lll`

    EXAMPLES::

        sage: from civerly.util import vec_to_int, int_to_vec
        sage: from civerly.component import RotateLayer_CVL
        sage: rot = RotateLayer_CVL(16, 4)
        sage: vec_to_int(rot(int_to_vec(0x182b, 16)))
        33457
        sage: vec_to_int(rot(rot(rot(rot(
        ....:   int_to_vec(0x182b, 16)
        ....: ))))) == 0x182b
        True

    """

    def __init__(self, input_length, r, word_coarseness=1, name=None):
        # convert r rotation to perm
        self.__r = r
        perm = list(range((-r) % input_length, input_length)) + list(
            range((-r) % input_length)
        )
        super().__init__(perm, word_coarseness=word_coarseness, name=name)

    @property
    def r(self):
        return self.__r

    def eval(self, x):
        return super().eval(x)

    def __repr__(self) -> str:
        if self.name is not None:
            return self.name
        return f"RL({self.input_length})"

    def _to_dict(self):
        return {
            "type": "RotateLayer_CVL",
            "name": self.name,
            "input_length": int(self.input_length),
            "r": int(self.r),
            "word_coarseness": int(self.word_coarseness),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(
            d["input_length"],
            d["r"],
            word_coarseness=d["word_coarseness"],
            name=d.get("name"),
        )

    def inv(self):
        r"""
        Creates an inverse instance of ``self``.

        EXAMPLES::

            sage: from civerly.util import int_to_vec, vec_to_int
            sage: from civerly.component import RotateLayer_CVL
            sage: rot = RotateLayer_CVL(16, 3)
            sage: vec_to_int(rot(rot.inv()(int_to_vec(0x39, 16)))) == 0x39
            True
            sage: vec_to_int(rot.inv()(rot(int_to_vec(0x1c, 16)))) == 0x1c
            True

        """
        return RotateLayer_CVL(
            input_length=self.input_length,
            r=(self.input_length // self.word_coarseness) - self.r,
            word_coarseness=self.word_coarseness,
            name=self.name,
        )


class SBox_CVL(Component):
    r"""
    The ``SBox_CVL`` class, implementing an SBox.

    INPUT:

        - ``S`` -- SageMath SBox; Determines the behaviour of the component.

        - ``name`` -- string (optional); Specifies the component name.

    OUTPUT: An ``SBox_CVL`` component.

    EXAMPLES::

        sage: from sage.crypto.sboxes import PRESENT
        sage: from civerly.util import int_to_vec, vec_to_int
        sage: from civerly.component import SBox_CVL
        sage: sb = SBox_CVL(PRESENT)
        sage: vec_to_int(sb(int_to_vec(0xd, 4)))
        7


    .. SEEALSO::
        - More on SageMath SBoxes: ``sage.crypto.sbox.SBox``
    """

    def __init__(self, S, name=None):
        super().__init__(S.input_size(), S.output_size(), name=name)
        self.__S = S

    def eval(self, x):
        # workaround for the fact that non-bijective SBoxes dont accept vectors
        return int_to_vec(self.__S(vec_to_int(x)), self.__S.output_size())

    @property
    def S(self):
        return self.__S

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"SBox({self.S.input_size()} -> {self.S.output_size()})"

    def _to_dict(self):
        return {
            "type": "SBox_CVL",
            "name": self.name,
            "S": [int(x) for x in self.S],
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(SBox(d["S"]), name=d.get("name"))

    def __milp_bitwise(self, model_options):
        r"""
        Bitwise SBox-Modeling is done by utilizing convex-hull based methods
        described in:

        - Yu Sasaki and Yosuke Todo: New Algorithm for Modeling S-box in {MILP}
        Based Differential and Division Trail Search
        (https://doi.org/10.1007/978-3-319-69284-5_11) or

        - Christina Boura and Daniel Coggia: Efficient MILP Modelings for
          Sboxes and Linear Layers of SPN ciphers
          (https://doi.org/10.13154/tosc.v2020.i3.327-361)

        TESTS:

            Test large-sbox modeling for toy cipher using a single SBox with a
            unique transition of (non-trivial) maximal probability::

                sage: from sage.crypto.sbox import SBox
                sage: from civerly.sboxcipher import SBoxCipher
                sage: from civerly.component import SBox_CVL
                sage: from civerly.model_options import *
                sage: from civerly.solvers import *
                sage: from civerly.util import suppress_output, vec_to_int
                sage: import tempfile
                sage: sb = SBox(
                ....:   (4, 0, 1, 8, 2, 5, 10, 7, 6, 9, 3, 11, 12, 13, 14, 15)
                ....: )
                sage: sbox = SBox_CVL(sb, "s-box")
                sage: cipher = SBoxCipher(4, 4, name="ToySingleSBoxCipher")
                sage: node = cipher.add_subcipher(
                ....:   sbox, [(cipher.IN, (i, i)) for i in range(4)]
                ....: )
                sage: cipher.add_output([(node, (i, i)) for i in range(4)])
                sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - scip
                ....:   model_options = MODEL_OPTIONS(
                ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
                ....:     optimization=OPTIMIZATION.MILP,
                ....:     granularity=GRANULARITY.BITWISE,
                ....:     sbox_modeling=SBOX_MODELING.DISTORTED_BALL,
                ....:     milp_solver=SOLVER.SCIP,
                ....:     path=Path(tmpdir))
                ....:   objective_value = cipher.analyse(model_options)
                ....:   print(objective_value)
                ....:   results = cipher.result["assignment"]
                ....:   in_diff  = vec_to_int(vector(
                ....:     GF(2), 4,
                ....:     [results['IN'][i] for i in range(4)]
                ....:   ))
                ....:   out_diff = vec_to_int(vector(
                ....:     GF(2), 4,
                ....:     [results['OUT'][i] for i in range(4)]
                ....:   ))
                ....:   ddt = sb.difference_distribution_table()
                ....:   print(ddt[in_diff][out_diff])
                ....:   print(ddt[in_diff][out_diff]/16.0 == 2**(-objective_value))
                36 variables and 66 constraints were written to ...
                1
                8
                True

            Test small-sbox modeling for toy cipher using a single SBox with a
            unique transition of (non-trivial) maximal probability::

                sage: from sage.crypto.sbox import SBox
                sage: from civerly.sboxcipher import SBoxCipher
                sage: from civerly.component import SBox_CVL
                sage: from civerly.model_options import *
                sage: from civerly.util import suppress_output, vec_to_int
                sage: import tempfile
                sage: sb = SBox(
                ....:   (4, 0, 1, 8, 2, 5, 10, 7, 6, 9, 3, 11, 12, 13, 14, 15)
                ....: )
                sage: sbox = SBox_CVL(sb, "s-box")
                sage: cipher = SBoxCipher(4, 4, name="ToySingleSBoxCipher")
                sage: node = cipher.add_subcipher(
                ....:   sbox, [(cipher.IN, (i, i)) for i in range(4)]
                ....: )
                sage: cipher.add_output([(node, (i, i)) for i in range(4)])
                sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - scip
                ....:   model_options = MODEL_OPTIONS(
                ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
                ....:     optimization=OPTIMIZATION.MILP,
                ....:     granularity=GRANULARITY.BITWISE,
                ....:     sbox_modeling=SBOX_MODELING.CONVEX_HULL,
                ....:     milp_solver=SOLVER.SCIP,
                ....:     path=Path(tmpdir))
                ....:   objective_value = cipher.analyse(model_options)
                ....:   print(objective_value)
                ....:   results = cipher.result["assignment"]
                ....:   in_diff  = vec_to_int(vector(
                ....:     GF(2), 4, [results['IN'][i] for i in range(4)]
                ....:   ))
                ....:   out_diff = vec_to_int(vector(
                ....:     GF(2), 4, [results['OUT'][i] for i in range(4)]
                ....:   ))
                ....:   ddt = sb.difference_distribution_table()
                ....:   print(ddt[in_diff][out_diff])
                ....:   print(ddt[in_diff][out_diff]/16.0 == 2**(-objective_value))
                36 variables and 50 constraints were written to ...
                1
                8
                True
        """

    def __sat_bitwise(self, model_options):
        r"""
        Generates the SAT constraints describing the differential or linear
        transitions through ``self.S``.

        Test large-sbox modeling for toy cipher using a single SBox with a
        unique transition of (non-trivial) maximal probability::

            sage: from sage.crypto.sbox import SBox
            sage: from civerly.sboxcipher import SBoxCipher
            sage: from civerly.component import SBox_CVL
            sage: from civerly.model_options import *
            sage: from civerly.util import suppress_output, vec_to_int
            sage: import tempfile
            sage: sb = SBox((4, 0, 1, 8, 2, 5, 10, 7, 6, 9, 3, 11, 12, 13, 14, 15))
            sage: sbox = SBox_CVL(sb, "s-box")
            sage: cipher = SBoxCipher(4, 4, name="ToySingleSBoxCipher")
            sage: node = cipher.add_subcipher(sbox, [(cipher.IN, (i, i)) for i in range(4)])
            sage: cipher.add_output([(node, (i, i)) for i in range(4)])
            sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - cryptominisat  # optional - espresso
            ....:   model_options = MODEL_OPTIONS(
            ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:     optimization=OPTIMIZATION.SAT,
            ....:     granularity=GRANULARITY.BITWISE,
            ....:     sbox_modeling=SBOX_MODELING.LOGICAL_COND_ESPRESSO,
            ....:     sat_solver=SOLVER.CRYPTOMINISAT,
            ....:     logic_minimizer=SOLVER.ESPRESSO,
            ....:     path=Path(tmpdir))
            ....:   objective_value = cipher.analyse(model_options)
            ....:   print(objective_value)
            ....:   results = cipher.result["assignment"]
            ....:   in_diff  = vec_to_int(
            ....:     vector(GF(2), 4, [results[i+1] for i in range(4)])
            ....:   )
            ....:   out_diff = vec_to_int(
            ....:     vector(GF(2), 4, [results[i+5] for i in range(4)])
            ....:   )
            ....:   print(sb.difference_distribution_table()[in_diff][out_diff])
            ....:   print(sb.difference_distribution_table()[in_diff][out_diff]/16.0
            ....:         == 2**(-objective_value))
            36 variables and 119 clauses were written to ...
            1
            8
            True

        Model PRESENT with LOGICAL_COND without reduction::

            sage: from civerly.cipher_implementations.present \
            ....:   import PRESENT_CVL
            sage: from civerly.model_options import *
            sage: import tempfile
            sage: with tempfile.TemporaryDirectory() as tmpdir:  # optional - cadical
            ....:   present_cipher = PRESENT_CVL(R=4)
            ....:   model_options = MODEL_OPTIONS(
            ....:     cryptanalysis=CRYPTANALYSIS.DIFFERENTIAL,
            ....:     optimization=OPTIMIZATION.SAT,
            ....:     granularity=GRANULARITY.BITWISE,
            ....:     linear_layer_modeling=LINEAR_LAYER_MODELING.EXCLUDE_ODD,
            ....:     sbox_modeling=SBOX_MODELING.LOGICAL_COND,
            ....:     sat_solver=SOLVER.CADICAL,
            ....:     path=Path(tmpdir))
            ....:   present_cipher.analyse(model_options)
            5312 variables and 134465 clauses were written to ...
            12
        """


class ROT_AND_CVL(Component):
    r"""

    This component is specially designed for SIMON-like ciphers.
    It allows for more precise results when modeling with SAT, since assuming
    independent inputs when modeling ``AND_CVL`` gives highly unrealistic
    results, especially when in reality the inputs are highly dependent on
    each other.

    EXAMPLES::

        sage: from civerly.component import ROT_AND_CVL
        sage: from civerly.util import int_to_vec, vec_to_int
        sage: ra = ROT_AND_CVL(16, 5, name="ra")
        sage: vec_to_int(ra(int_to_vec(0x7451, 16)))
        0
        sage: vec_to_int(ra(int_to_vec(0x1821, 16)))
        33


    TESTS::

        sage: import random
        sage: from civerly.util import int_to_vec
        sage: from civerly.andrx import AndRX
        sage: from civerly.component import ROT_AND_CVL, RotateLayer_CVL, AND_CVL
        sage: arr = []
        sage: for _ in range(10):
        ....:   n = random.randint(2, 64)
        ....:   r = random.randint(1, n-1)
        ....:   ra = ROT_AND_CVL(n, r=r, name="ra")
        ....:   rot_comp = RotateLayer_CVL(n, r)
        ....:   and_comp = AND_CVL(n)
        ....:   ra_cipher = AndRX(n, 1, 1, name="ra_cipher")
        ....:   node = ra_cipher.add_subcipher(rot_comp, [(ra_cipher.IN, (0, 0))])
        ....:   node = ra_cipher.add_subcipher(and_comp, [(ra_cipher.IN, (0, 0)), (node, (0, 1))])
        ....:   ra_cipher.add_output([(node, (0, 0))])
        ....:   plaintext = int_to_vec(random.randint(0, (1 << n) - 1), n)
        ....:   arr.append(ra_cipher(plaintext) == ra(plaintext))
        sage: all(arr)
        True


    """

    def __init__(self, word_length, r, name=None):
        assert r % word_length != 0, f"{r} must be non-zero mod {word_length}!"
        super().__init__(word_length, word_length, name=name)
        self.__word_length = word_length
        self.__r = r % self.word_length

    @property
    def word_length(self):
        return self.__word_length

    @property
    def r(self):
        return self.__r

    def eval(self, x):
        # Accepts a vector of length n ``x``, and returns ``x & (x <<< r)``.
        A = vec_to_int(x)
        B = vec_to_int(
            list(x[self.r % self.word_length :]) + list(x[: self.r % self.word_length])
        )
        return int_to_vec(A & B, self.word_length)

    def __repr__(self):
        if self.name is not None:
            return self.name
        return f"ROT_AND({self.word_length}, {self.r})"

    def _to_dict(self):
        return {
            "type": "ROT_AND_CVL",
            "name": self.name,
            "word_length": int(self.word_length),
            "r": int(self.r),
        }

    @classmethod
    def _from_dict(cls, d):
        return cls(d["word_length"], d["r"], name=d.get("name"))
