namespace WebhookSignatureVerifier;

/// <summary>A scheme whose signed timestamp is checked against a tolerance window.</summary>
public interface ITimestampToleranceScheme
{
    /// <summary>
    /// Gets the largest distance between the signed timestamp and the current time that is still accepted.
    /// A timestamp is acceptable while <c>|now - timestamp| &lt;= Tolerance</c>.
    /// </summary>
    TimeSpan Tolerance { get; }
}
