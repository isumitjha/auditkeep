/** An error the API reports to the caller as-is: a status code and a plain message. */
export class ApiError extends Error {
    readonly status: number;
    readonly retryAfter: number | null;

    constructor(status: number, message: string, retryAfter: number | null = null) {
        super(message);
        this.status = status;
        this.retryAfter = retryAfter;
    }
}

export const notFound = (what = "not found") => new ApiError(404, what);
export const forbidden = (why = "you are not allowed to do this") => new ApiError(403, why);
export const badRequest = (why: string) => new ApiError(400, why);
export const conflict = (why: string) => new ApiError(409, why);
