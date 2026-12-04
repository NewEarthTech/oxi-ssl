use core::fmt;

/// The class of a tag (X.680 section 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Types X.680 defines, such as INTEGER and SEQUENCE.
    Universal,
    /// Types one application defines.
    Application,
    /// Tags that tell apart the components of one SEQUENCE, SET, or CHOICE,
    /// written `[n]` in ASN.1.
    ContextSpecific,
    /// Types one enterprise defines.
    Private,
}

/// An ASN.1 tag as DER encodes it: a class, the constructed bit, and a number
/// (X.690 section 8.1.2).
///
/// The constructed bit is part of the tag, so a constructed OCTET STRING does
/// not equal [`Tag::OCTET_STRING`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tag {
    class: Class,
    constructed: bool,
    number: u32,
}

impl Tag {
    /// BOOLEAN.
    pub const BOOLEAN: Self = Self::universal(1);
    /// INTEGER.
    pub const INTEGER: Self = Self::universal(2);
    /// BIT STRING.
    pub const BIT_STRING: Self = Self::universal(3);
    /// OCTET STRING.
    pub const OCTET_STRING: Self = Self::universal(4);
    /// NULL.
    pub const NULL: Self = Self::universal(5);
    /// OBJECT IDENTIFIER.
    pub const OBJECT_IDENTIFIER: Self = Self::universal(6);
    /// ENUMERATED.
    pub const ENUMERATED: Self = Self::universal(10);
    /// UTF8String.
    pub const UTF8_STRING: Self = Self::universal(12);
    /// PrintableString.
    pub const PRINTABLE_STRING: Self = Self::universal(19);
    /// IA5String.
    pub const IA5_STRING: Self = Self::universal(22);
    /// UTCTime.
    pub const UTC_TIME: Self = Self::universal(23);
    /// GeneralizedTime.
    pub const GENERALIZED_TIME: Self = Self::universal(24);
    /// SEQUENCE and SEQUENCE OF.
    pub const SEQUENCE: Self = Self::new(Class::Universal, true, 16);
    /// SET and SET OF.
    pub const SET: Self = Self::new(Class::Universal, true, 17);

    /// A tag with the given class, form, and number.
    pub const fn new(class: Class, constructed: bool, number: u32) -> Self {
        Self {
            class,
            constructed,
            number,
        }
    }

    /// The primitive context-specific tag `[number]`, used for an IMPLICIT
    /// tag on a primitive type.
    pub const fn context(number: u32) -> Self {
        Self::new(Class::ContextSpecific, false, number)
    }

    /// The constructed context-specific tag `[number]`, used for an EXPLICIT
    /// tag and for an IMPLICIT tag on a constructed type.
    pub const fn context_constructed(number: u32) -> Self {
        Self::new(Class::ContextSpecific, true, number)
    }

    const fn universal(number: u32) -> Self {
        Self::new(Class::Universal, false, number)
    }

    /// The context-specific tag `[number]` that replaces this tag under
    /// IMPLICIT tagging. It keeps this tag's form.
    pub const fn implicit(self, number: u32) -> Self {
        Self::new(Class::ContextSpecific, self.constructed, number)
    }

    /// The tag's class.
    pub const fn class(self) -> Class {
        self.class
    }

    /// Whether the element's contents are a series of elements.
    pub const fn is_constructed(self) -> bool {
        self.constructed
    }

    /// The tag's number within its class.
    pub const fn number(self) -> u32 {
        self.number
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = match self.class {
            Class::Universal => "UNIVERSAL ",
            Class::Application => "APPLICATION ",
            Class::ContextSpecific => "",
            Class::Private => "PRIVATE ",
        };
        let form = if self.constructed { " constructed" } else { "" };
        write!(f, "[{class}{}]{form}", self.number)
    }
}
