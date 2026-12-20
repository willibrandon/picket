namespace Picket.Report;

/// <summary>
/// Runs a Go function over converted arguments. Interface parameters receive
/// the dynamic value, or an invalid value for nil. Returned errors and panics
/// are thrown as <see cref="GoCallException"/>.
/// </summary>
internal delegate GoValue GoFuncBody(GoValue[] arguments);
